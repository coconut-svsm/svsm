/* SPDX-License-Identifier: MIT OR Apache-2.0 */

OUTPUT_ARCH(i386:x86-64)

SECTIONS
{
	. = 0xffffff8000000000;
	.text : {
		*(.startup.*)
		*(.text)
		*(.text.*)
		. = ALIGN(16);
		entry_code_start = .;
		*(.entry.text)
		entry_code_end = .;
		. = ALIGN(16);
		early_exception_table_start = .;
		KEEP(*(__early_exception_table))
		early_exception_table_end = .;
		. = ALIGN(16);
		exception_table_start = .;
		KEEP(*(__exception_table))
		exception_table_end = .;
	}
	. = ALIGN(4096);
	.rodata : { *(.rodata) *(.rodata.*) }
	. = ALIGN(4096);
	.got : { *(.got) *(.got.*) }
	. = ALIGN(4096);
	.data : { *(.data) *(.data.*) }
	. = ALIGN(4096);
	.percpu : {
		percpu_start = .;
		KEEP(*(.percpu.header))
		KEEP(*(.percpu))
		percpu_end = .;
	}
	/* Only the lower half of each runtime 64 KiB slot holds a template copy. */
	ASSERT(SIZEOF(.percpu) > 0 && SIZEOF(.percpu) <= 32 * 1024,
	       ".percpu section must be nonempty and at most 32 KiB")
	ASSERT(ALIGNOF(.percpu) <= 4096, ".percpu requires more than page alignment")
	. = ALIGN(4096);
	.ro_after_init : {
		ro_after_init_start = .;
		*(.ro_after_init) *(.ro_after_init.*)
		. = ALIGN(4096);
		ro_after_init_end = .;
	}
	. = ALIGN(4096);
	.bss : {
		*(.bss) *(.bss.*)
		. = ALIGN(4096);
	}
	. = ALIGN(4096);
}

ENTRY(startup_64)
