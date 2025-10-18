use cloudflare_troubleshooting::packet::{Packet, PacketParser};
use criterion::{black_box, criterion_group, criterion_main, Criterion};
use uuid::Uuid;

fn bench_parse_1mb_body(c: &mut Criterion) {
    c.bench_function("parse_1mb_body", |b| {
        b.iter_with_setup(
            || {
                // Setup: Create ~1 MB of encoded packets
                let stream_id = Uuid::new_v4();
                let packet_payload_size = 1024; // 1 KB per packet
                let total_packets = 1000; // ~1 MB total

                let mut body = Vec::new();
                for i in 0..total_packets {
                    let packet = Packet::new(stream_id, i, total_packets, packet_payload_size);
                    body.extend_from_slice(&packet.encode());
                }
                body
            },
            |body| {
                // Benchmark: Parse the entire body at once
                let mut parser = PacketParser::new(&body);

                let mut count = 0;
                while let Ok(Some(_packet)) = parser.parse_next() {
                    count += 1;
                }

                black_box(count);
            },
        );
    });
}

criterion_group!(benches, bench_parse_1mb_body);
criterion_main!(benches);
