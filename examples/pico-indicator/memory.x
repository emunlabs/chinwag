/* Wired Pico 2. First eight SRAM banks only. */
MEMORY {
    FLASH : ORIGIN = 0x10000000, LENGTH = 4096K
    RAM   : ORIGIN = 0x20000000, LENGTH = 512K
}

/* The RP2350 ROM scans the first 4 KiB of flash for the image definition. */
SECTIONS {
    .start_block : ALIGN(4) {
        KEEP(*(.start_block));
    } > FLASH
} INSERT AFTER .vector_table;

_stext = ADDR(.start_block) + SIZEOF(.start_block);
ASSERT(SIZEOF(.start_block) > 0 && _stext <= 0x10001000, "Missing or misplaced RP2350 image definition");
