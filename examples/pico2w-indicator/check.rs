// SPDX-License-Identifier: Apache-2.0
fn word(block: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(block[offset..offset + 4].try_into().unwrap())
}
fn main() {
    let all = std::fs::read(std::env::args_os().nth(1).expect("Pass the UF2 path")).unwrap();
    assert!(all.len() >= 1024);
    assert_eq!(all.len() % 512, 0);
    let pages = all.len() / 512 - 1;
    let mut image = Vec::new();
    for (n, block) in all.chunks_exact(512).enumerate() {
        assert_eq!(word(block, 0), 0x0a324655);
        assert_eq!(word(block, 4), 0x9e5d5157);
        assert_eq!(word(block, 508), 0x0ab16f30);
        assert_eq!(word(block, 16), 256);
        if n == 0 {
            assert_eq!(word(block, 28), 0xe48bff57);
            assert_eq!(word(block, 12), 0x10ffff00);
        } else {
            assert_eq!(word(block, 28), 0xe48bff59);
            assert_eq!(word(block, 12), 0x10000000 + 256 * (n as u32 - 1));
            assert_eq!(word(block, 20), n as u32 - 1);
            assert_eq!(word(block, 24), pages as u32);
            image.extend_from_slice(&block[32..288]);
        }
    }
    assert_eq!(word(&image, 0), 0x20080000);
    let reset = word(&image, 4);
    assert!(reset & 1 == 1 && (0x10000000..0x10000000 + image.len() as u32).contains(&reset));
    assert_eq!(word(&image, 0x114), 0xffffded3);
    for s in ["CW1 LIGHT 1", "CW1 OK\n", "Chinwag Pico 2 W Indicator"] {
        assert!(image.windows(s.len()).any(|w| w == s.as_bytes()));
    }
    println!(
        "PASS {pages} RP2350 ARM-S pages plus absolute block, SP={:#x} reset={reset:#x}, image marker, protocol bytes, USB product string",
        word(&image, 0)
    );
}
