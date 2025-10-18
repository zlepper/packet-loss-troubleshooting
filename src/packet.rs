use uuid::Uuid;

pub const START_MAGIC: u32 = 0xDEADBEEF;
pub const END_MAGIC: u32 = 0xBEEFDEAD;
pub const HEADER_SIZE: usize = 4 + 16 + 8 + 8 + 8 + 4; // magic + uuid + seq + total + ts + len
pub const FOOTER_SIZE: usize = 4 + 4; // crc + end_magic
pub const MIN_PACKET_SIZE: usize = HEADER_SIZE + FOOTER_SIZE;
const PAYLOAD_FILL_PATTERN: u8 = 0xAA;

#[derive(Debug, Clone)]
pub struct Packet {
    pub stream_id: Uuid,
    pub sequence_id: u64,
    pub total_packets: u64,
    pub timestamp_nanos: u64,
    pub payload: Vec<u8>,
}

impl Packet {
    pub fn new(stream_id: Uuid, sequence_id: u64, total_packets: u64, payload_size: usize) -> Self {
        let timestamp_nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("System time is before UNIX epoch")
            .as_nanos() as u64;

        Self {
            stream_id,
            sequence_id,
            total_packets,
            timestamp_nanos,
            payload: vec![PAYLOAD_FILL_PATTERN; payload_size],
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let payload_len = self.payload.len() as u32;
        let total_size = MIN_PACKET_SIZE + self.payload.len();
        let mut buffer = Vec::with_capacity(total_size);

        // Write header
        buffer.extend_from_slice(&START_MAGIC.to_be_bytes());
        buffer.extend_from_slice(self.stream_id.as_bytes());
        buffer.extend_from_slice(&self.sequence_id.to_be_bytes());
        buffer.extend_from_slice(&self.total_packets.to_be_bytes());
        buffer.extend_from_slice(&self.timestamp_nanos.to_be_bytes());
        buffer.extend_from_slice(&payload_len.to_be_bytes());
        buffer.extend_from_slice(&self.payload);

        // Calculate CRC32 over everything so far
        let crc = crc32fast::hash(&buffer);
        buffer.extend_from_slice(&crc.to_be_bytes());
        buffer.extend_from_slice(&END_MAGIC.to_be_bytes());

        buffer
    }
}

#[derive(Debug)]
pub enum ParseError {
    StartMagic,
    EndMagic,
    Crc,
}

pub struct PacketParser<'a> {
    buffer: &'a [u8],
}

impl<'a> PacketParser<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { buffer: data }
    }

    pub fn parse_next(&mut self) -> Result<Option<Packet>, ParseError> {
        // Fast path: check if buffer starts with START_MAGIC
        let start_magic_bytes = START_MAGIC.to_be_bytes();
        let start_pos = if self.buffer.len() >= 4 && &self.buffer[..4] == start_magic_bytes {
            0
        } else {
            // Slow path: search for START_MAGIC
            match self.buffer.windows(4).position(|w| w == start_magic_bytes) {
                Some(pos) => pos,
                None => {
                    // No start magic found, keep last 3 bytes in case magic is split
                    let keep = self.buffer.len().saturating_sub(3);
                    self.buffer = &self.buffer[keep..];
                    return Ok(None);
                }
            }
        };

        // Advance buffer past any garbage
        self.buffer = &self.buffer[start_pos..];

        // Check if we have enough data for minimum packet
        if self.buffer.len() < MIN_PACKET_SIZE {
            return Ok(None);
        }

        // Parse payload length from header
        let payload_len = u32::from_be_bytes(self.buffer[44..48].try_into().unwrap()) as usize;
        let expected_total_size = MIN_PACKET_SIZE + payload_len;

        // Check if we have the complete packet
        if self.buffer.len() < expected_total_size {
            return Ok(None);
        }

        let packet_data = &self.buffer[..expected_total_size];

        // Parse fields using slice operations
        let stream_id = Uuid::from_bytes(packet_data[4..20].try_into().unwrap());
        let sequence_id = u64::from_be_bytes(packet_data[20..28].try_into().unwrap());
        let total_packets = u64::from_be_bytes(packet_data[28..36].try_into().unwrap());
        let timestamp_nanos = u64::from_be_bytes(packet_data[36..44].try_into().unwrap());

        // Extract payload
        let payload_start = HEADER_SIZE;
        let payload_end = payload_start + payload_len;
        let payload = packet_data[payload_start..payload_end].to_vec();

        // Verify CRC32
        let crc_offset = payload_end;
        let stored_crc = u32::from_be_bytes(packet_data[crc_offset..crc_offset + 4].try_into().unwrap());
        let calculated_crc = crc32fast::hash(&packet_data[..crc_offset]);

        if stored_crc != calculated_crc {
            self.buffer = &self.buffer[expected_total_size..];
            return Err(ParseError::Crc);
        }

        // Verify end magic
        let end_magic_offset = crc_offset + 4;
        let end_magic = u32::from_be_bytes(packet_data[end_magic_offset..end_magic_offset + 4].try_into().unwrap());

        if end_magic != END_MAGIC {
            self.buffer = &self.buffer[expected_total_size..];
            return Err(ParseError::EndMagic);
        }

        // Advance buffer past this packet
        self.buffer = &self.buffer[expected_total_size..];

        Ok(Some(Packet {
            stream_id,
            sequence_id,
            total_packets,
            timestamp_nanos,
            payload,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_packet_encode_decode() {
        let stream_id = Uuid::new_v4();
        let packet = Packet::new(stream_id, 42, 100, 256);
        let encoded = packet.encode();

        let mut parser = PacketParser::new(&encoded);

        let decoded = parser.parse_next().unwrap().unwrap();
        assert_eq!(decoded.stream_id, stream_id);
        assert_eq!(decoded.sequence_id, 42);
        assert_eq!(decoded.total_packets, 100);
        assert_eq!(decoded.payload.len(), 256);
    }

    #[test]
    fn test_multiple_packets() {
        let stream_id = Uuid::new_v4();
        let packet1 = Packet::new(stream_id, 0, 100, 64);
        let packet2 = Packet::new(stream_id, 1, 100, 64);
        let packet3 = Packet::new(stream_id, 2, 100, 64);

        let mut data = Vec::new();
        data.extend_from_slice(&packet1.encode());
        data.extend_from_slice(&packet2.encode());
        data.extend_from_slice(&packet3.encode());

        let mut parser = PacketParser::new(&data);

        let p1 = parser.parse_next().unwrap().unwrap();
        assert_eq!(p1.sequence_id, 0);

        let p2 = parser.parse_next().unwrap().unwrap();
        assert_eq!(p2.sequence_id, 1);

        let p3 = parser.parse_next().unwrap().unwrap();
        assert_eq!(p3.sequence_id, 2);

        assert!(parser.parse_next().unwrap().is_none());
    }

    #[test]
    fn test_corrupted_crc() {
        let stream_id = Uuid::new_v4();
        let packet = Packet::new(stream_id, 0, 100, 64);
        let mut encoded = packet.encode();

        // Corrupt the CRC (4 bytes before the end magic)
        let crc_offset = encoded.len() - 8;
        encoded[crc_offset] ^= 0xFF;

        let mut parser = PacketParser::new(&encoded);

        let result = parser.parse_next();
        assert!(matches!(result, Err(ParseError::Crc)));
    }

    #[test]
    fn test_corrupted_end_magic() {
        let stream_id = Uuid::new_v4();
        let packet = Packet::new(stream_id, 0, 100, 64);
        let mut encoded = packet.encode();

        // Corrupt the end magic
        let end_magic_offset = encoded.len() - 4;
        encoded[end_magic_offset] ^= 0xFF;

        let mut parser = PacketParser::new(&encoded);

        let result = parser.parse_next();
        assert!(matches!(result, Err(ParseError::EndMagic)));
    }

    #[test]
    fn test_truncated_packet() {
        let stream_id = Uuid::new_v4();
        let packet = Packet::new(stream_id, 0, 100, 256);
        let encoded = packet.encode();

        // Truncate the packet halfway through
        let truncated = &encoded[..encoded.len() / 2];

        let mut parser = PacketParser::new(truncated);

        // Should return None (incomplete packet)
        let result = parser.parse_next().unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn test_garbage_before_packet() {
        let stream_id = Uuid::new_v4();
        let packet = Packet::new(stream_id, 0, 100, 64);
        let encoded = packet.encode();

        let mut data = vec![0xFF; 100]; // 100 bytes of garbage
        data.extend_from_slice(&encoded);

        let mut parser = PacketParser::new(&data);

        let decoded = parser.parse_next().unwrap().unwrap();
        assert_eq!(decoded.sequence_id, 0);
    }

    #[test]
    fn test_partial_packet_then_complete() {
        let stream_id = Uuid::new_v4();
        let packet = Packet::new(stream_id, 5, 100, 128);
        let encoded = packet.encode();

        let split_at = encoded.len() / 2;

        // Test partial packet returns None
        let mut parser1 = PacketParser::new(&encoded[..split_at]);
        assert!(parser1.parse_next().unwrap().is_none());

        // Test complete packet parses successfully
        let mut parser2 = PacketParser::new(&encoded);
        let decoded = parser2.parse_next().unwrap().unwrap();
        assert_eq!(decoded.sequence_id, 5);
    }

    #[test]
    fn test_zero_length_payload() {
        let stream_id = Uuid::new_v4();
        let packet = Packet::new(stream_id, 10, 50, 0);
        let encoded = packet.encode();

        let mut parser = PacketParser::new(&encoded);

        let decoded = parser.parse_next().unwrap().unwrap();
        assert_eq!(decoded.sequence_id, 10);
        assert_eq!(decoded.payload.len(), 0);
    }

    #[test]
    fn test_large_payload() {
        let stream_id = Uuid::new_v4();
        let packet = Packet::new(stream_id, 0, 1, 65536); // 64KB payload
        let encoded = packet.encode();

        let mut parser = PacketParser::new(&encoded);

        let decoded = parser.parse_next().unwrap().unwrap();
        assert_eq!(decoded.payload.len(), 65536);
    }

    #[test]
    fn test_packet_with_corruption_then_valid() {
        let stream_id = Uuid::new_v4();
        let bad_packet = Packet::new(stream_id, 0, 100, 64);
        let good_packet = Packet::new(stream_id, 1, 100, 64);

        let mut bad_encoded = bad_packet.encode();
        let good_encoded = good_packet.encode();

        // Corrupt the bad packet's CRC
        let crc_offset = bad_encoded.len() - 8;
        bad_encoded[crc_offset] ^= 0xFF;

        let mut data = Vec::new();
        data.extend_from_slice(&bad_encoded);
        data.extend_from_slice(&good_encoded);

        let mut parser = PacketParser::new(&data);

        // First parse should fail with CRC error
        let result1 = parser.parse_next();
        assert!(matches!(result1, Err(ParseError::Crc)));

        // Second parse should succeed with the good packet
        let result2 = parser.parse_next().unwrap().unwrap();
        assert_eq!(result2.sequence_id, 1);
    }

}
