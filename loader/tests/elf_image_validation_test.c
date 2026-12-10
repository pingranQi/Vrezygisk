/* SPDX-License-Identifier: AGPL-3.0-only
 * /data/adb/modules/rezygisk/loader/tests/elf_image_validation_test.c
 *
 * Host-side regression tests for checked ELF layout and GNU_RELRO validation.
 */
#include "elf_image_validation.h"
#include "vex_elf_version.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void init_image(ElfW(Ehdr) *eh, ElfW(Phdr) *phdr) {
  memset(eh, 0, sizeof(*eh));
  memset(phdr, 0, 3 * sizeof(*phdr));

  memcpy(eh->e_ident, ELFMAG, SELFMAG);
  eh->e_ident[EI_CLASS] = VEX_ELF_NATIVE_CLASS;
  eh->e_ident[EI_DATA] = ELFDATA2LSB;
  eh->e_ident[EI_VERSION] = EV_CURRENT;
  eh->e_type = ET_DYN;
  eh->e_machine = VEX_ELF_NATIVE_MACHINE;
  eh->e_version = EV_CURRENT;
  eh->e_ehsize = sizeof(*eh);
  eh->e_phoff = sizeof(*eh);
  eh->e_phentsize = sizeof(*phdr);
  eh->e_phnum = 2;

  phdr[0].p_type = PT_LOAD;
  phdr[0].p_offset = 0x4000;
  phdr[0].p_vaddr = 0x4000;
  phdr[0].p_filesz = 0x3000;
  phdr[0].p_memsz = 0x4000;
  phdr[0].p_flags = PF_R | PF_W;
  phdr[0].p_align = 0x1000;

  phdr[1].p_type = PT_DYNAMIC;
  phdr[1].p_offset = 0x4100;
  phdr[1].p_vaddr = 0x4100;
  phdr[1].p_filesz = sizeof(ElfW(Dyn));
  phdr[1].p_memsz = sizeof(ElfW(Dyn));
  phdr[1].p_flags = PF_R | PF_W;
  phdr[1].p_align = sizeof(ElfW(Addr));
}

static int validate(ElfW(Ehdr) *eh, ElfW(Phdr) *phdr, size_t page_size) {
  ElfW(Addr) low = 0;
  size_t map_size = 0;
  const uint64_t file_size = 0x10000;
  return vex_elf_validate_layout(eh, phdr, file_size, page_size,
                                 &low, &map_size) ? 1 : 0;
}

static int expect(const char *name, int actual, int expected) {
  if (actual == expected) {
    printf("[PASS] %s\n", name);
    return 0;
  }
  fprintf(stderr, "[FAIL] %s: expected %d, got %d\n",
          name, expected, actual);
  return 1;
}

int main(void) {
  int failures = 0;

  /* GNU version metadata: hashes, version indices and DT_NEEDED association. */
  failures += expect("ELF version hash: known value",
      vex_elf_version_hash("VER_1") == 5941281u, 1);
  uintptr_t symbol_address = 0;
  failures += expect("dynsym: rebase ordinary defined symbol",
      vex_elf_symbol_runtime_address(1, 0x1234, 0x100000, &symbol_address) &&
          symbol_address == 0x101234, 1);
  failures += expect("dynsym: preserve SHN_ABS value",
      vex_elf_symbol_runtime_address(SHN_ABS, 0x1234, 0x100000,
                                     &symbol_address) && symbol_address == 0x1234, 1);
  failures += expect("dynsym: reject SHN_UNDEF as a definition",
      vex_elf_symbol_runtime_address(SHN_UNDEF, 0x1234, 0x100000,
                                     &symbol_address), 0);
  failures += expect("dynsym: reject SHN_COMMON",
      vex_elf_symbol_runtime_address(SHN_COMMON, 0x1234, 0x100000,
                                     &symbol_address), 0);
  failures += expect("dynsym: reject load-bias overflow",
      vex_elf_symbol_runtime_address(1, UINT64_MAX, 1, &symbol_address), 0);
  failures += expect("dynsym: reject TLS symbol type",
      vex_elf_symbol_type_supported(STT_TLS), 0);
  failures += expect("dynsym: reject GNU IFUNC symbol type",
      vex_elf_symbol_type_supported(STT_GNU_IFUNC), 0);
  failures += expect("dynsym: accept ordinary function type",
      vex_elf_symbol_type_supported(STT_FUNC), 1);
  failures += expect("dynsym: accept global undefined binding",
      vex_elf_undefined_symbol_binding_supported(STB_GLOBAL), 1);
  failures += expect("dynsym: accept weak undefined binding",
      vex_elf_undefined_symbol_binding_supported(STB_WEAK), 1);
  failures += expect("dynsym: reject local undefined binding",
      vex_elf_undefined_symbol_binding_supported(STB_LOCAL), 0);
  failures += expect("relocation: R_*_NONE is a no-op",
      vex_elf_relocation_is_noop(0), 1);
  failures += expect("relocation: nonzero type is not a no-op",
      vex_elf_relocation_is_noop(1), 0);
  failures += expect("relocation tables: adjacent ranges are disjoint",
      vex_elf_ranges_disjoint_u64(0x1000, 0x100, 0x1100, 0x80), 1);
  failures += expect("relocation tables: reject partial overlap",
      vex_elf_ranges_disjoint_u64(0x1000, 0x100, 0x1080, 0x80), 0);
  failures += expect("relocation tables: zero-sized range is disjoint",
      vex_elf_ranges_disjoint_u64(0x1000, 0x100, 0x1080, 0), 1);
  failures += expect("relocation tables: reject arithmetic overflow",
      vex_elf_ranges_disjoint_u64(UINT64_MAX - 4, 8, 0, 1), 0);
  ElfW(Phdr) tls_probe[1];
  memset(tls_probe, 0, sizeof(tls_probe));
  failures += expect("PT_TLS: no TLS program header",
      vex_elf_has_pt_tls(tls_probe, 1), 0);
  tls_probe[0].p_type = PT_TLS;
  failures += expect("PT_TLS: reject TLS program header",
      vex_elf_has_pt_tls(tls_probe, 1), 1);
  const char verneed_strings[] = "libfoo.so\0VER_1\0libfoo.so\0";
  const uint32_t version_name_offset = (uint32_t)sizeof("libfoo.so");
  failures += expect("GNU version strings: reject empty string",
      vex_elf_version_string(verneed_strings, sizeof(verneed_strings),
                             (uint32_t)sizeof("libfoo.so") - 1u), 0);
  const size_t duplicate_needed_offset =
      (size_t)sizeof("libfoo.so") + (size_t)sizeof("VER_1");
  struct vex_elf_verneed vn = {
    .version = 1, .count = 1, .file = 0,
    .aux = sizeof(struct vex_elf_verneed), .next = 0
  };
  struct vex_elf_vernaux vna = {
    .hash = 0, .flags = 0, .other = 2,
    .name = version_name_offset, .next = 0
  };
  vna.hash = vex_elf_version_hash(verneed_strings + version_name_offset);
  uint8_t verneed_blob[sizeof(vn) + sizeof(vna)];
  memcpy(verneed_blob, &vn, sizeof(vn));
  memcpy(verneed_blob + sizeof(vn), &vna, sizeof(vna));
  const size_t needed_offsets[] = {0};
  failures += expect("VERNEED: valid hash and needed library",
      vex_elf_verneed_files_match_needed(verneed_blob, sizeof(verneed_blob), 1,
          verneed_strings, sizeof(verneed_strings), needed_offsets, 1), 1);
  uint8_t need_index_map[0x8000] = {0};
  failures += expect("VERNEED: collect unique version index",
      vex_elf_collect_verneed_indices(verneed_blob, sizeof(verneed_blob), 1,
          verneed_strings, sizeof(verneed_strings), need_index_map,
          sizeof(need_index_map)) && need_index_map[2] == 1, 1);
  struct vex_elf_vernaux duplicate_vna[2] = {vna, vna};
  duplicate_vna[0].next = sizeof(struct vex_elf_vernaux);
  duplicate_vna[1].next = 0;
  struct vex_elf_verneed duplicate_vn = vn;
  duplicate_vn.count = 2;
  uint8_t duplicate_verneed_blob[sizeof(duplicate_vn) + sizeof(duplicate_vna)];
  memcpy(duplicate_verneed_blob, &duplicate_vn, sizeof(duplicate_vn));
  memcpy(duplicate_verneed_blob + sizeof(duplicate_vn), duplicate_vna,
         sizeof(duplicate_vna));
  memset(need_index_map, 0, sizeof(need_index_map));
  failures += expect("VERNEED: reject duplicate version indices",
      vex_elf_collect_verneed_indices(duplicate_verneed_blob,
          sizeof(duplicate_verneed_blob), 1, verneed_strings,
          sizeof(verneed_strings), need_index_map, sizeof(need_index_map)), 0);
  vna.flags = 4u; /* VER_FLG_INFO: informational requirement */
  memcpy(verneed_blob + sizeof(vn), &vna, sizeof(vna));
  failures += expect("VERNEED: accept VER_FLG_INFO",
      vex_elf_validate_verneed(verneed_blob, sizeof(verneed_blob), 1,
          verneed_strings, sizeof(verneed_strings)), 1);
  vna.flags = 8u;
  memcpy(verneed_blob + sizeof(vn), &vna, sizeof(vna));
  failures += expect("VERNEED: reject unknown requirement flags",
      vex_elf_validate_verneed(verneed_blob, sizeof(verneed_blob), 1,
          verneed_strings, sizeof(verneed_strings)), 0);
  vna.flags = 0;
  memcpy(verneed_blob + sizeof(vn), &vna, sizeof(vna));
  const size_t duplicate_needed_offsets[] = {duplicate_needed_offset};
  failures += expect("VERNEED: match duplicate DT_NEEDED string by name",
      vex_elf_verneed_files_match_needed(verneed_blob, sizeof(verneed_blob), 1,
          verneed_strings, sizeof(verneed_strings), duplicate_needed_offsets, 1), 1);
  const size_t invalid_needed_offsets[] = {sizeof(verneed_strings)};
  failures += expect("VERNEED: reject out-of-range DT_NEEDED name",
      vex_elf_verneed_files_match_needed(verneed_blob, sizeof(verneed_blob), 1,
          verneed_strings, sizeof(verneed_strings), invalid_needed_offsets, 1), 0);
  struct vex_elf_version_requirement requirement;
  failures += expect("VERNEED: resolve unique version index",
      vex_elf_find_verneed(verneed_blob, sizeof(verneed_blob), 1,
          verneed_strings, sizeof(verneed_strings), 2, &requirement) &&
          requirement.file_offset == 0 && requirement.name_offset == version_name_offset &&
          requirement.index == 2, 1);
  failures += expect("VERNEED: reject non-DT_NEEDED vn_file",
      vex_elf_verneed_files_match_needed(verneed_blob, sizeof(verneed_blob), 1,
          verneed_strings, sizeof(verneed_strings), needed_offsets, 0), 0);
  vna.hash ^= 1u;
  memcpy(verneed_blob + sizeof(vn), &vna, sizeof(vna));
  failures += expect("VERNEED: reject mismatched version hash",
      vex_elf_validate_verneed(verneed_blob, sizeof(verneed_blob), 1,
          verneed_strings, sizeof(verneed_strings)), 0);
  vna.hash = vex_elf_version_hash(verneed_strings + version_name_offset);
  vna.other = 0xff02u;
  memcpy(verneed_blob + sizeof(vn), &vna, sizeof(vna));
  failures += expect("VERNEED: reject reserved version index",
      vex_elf_validate_verneed(verneed_blob, sizeof(verneed_blob), 1,
          verneed_strings, sizeof(verneed_strings)), 0);
  vna.other = 0x7f02u;
  memcpy(verneed_blob + sizeof(vn), &vna, sizeof(vna));
  failures += expect("VERNEED: accept highest non-reserved index range",
      vex_elf_validate_verneed(verneed_blob, sizeof(verneed_blob), 1,
          verneed_strings, sizeof(verneed_strings)), 1);
  vna.other = 2;
  memcpy(verneed_blob + sizeof(vn), &vna, sizeof(vna));

  const char verdef_strings[] = "VER_1\0";
  struct vex_elf_verdef vd = {
    .version = 1, .flags = 0, .index = 2, .count = 1,
    .hash = 0, .aux = sizeof(struct vex_elf_verdef), .next = 0
  };
  struct vex_elf_verdaux vda = {.name = 0, .next = 0};
  vd.hash = vex_elf_version_hash(verdef_strings);
  uint8_t verdef_blob[sizeof(vd) + sizeof(vda)];
  memcpy(verdef_blob, &vd, sizeof(vd));
  memcpy(verdef_blob + sizeof(vd), &vda, sizeof(vda));
  failures += expect("VERDEF: valid primary-name hash",
      vex_elf_validate_verdef(verdef_blob, sizeof(verdef_blob), 1,
          verdef_strings, sizeof(verdef_strings)), 1);
  uint8_t def_index_map[0x8000] = {0};
  failures += expect("VERDEF: collect unique version index",
      vex_elf_collect_verdef_indices(verdef_blob, sizeof(verdef_blob), 1,
          verdef_strings, sizeof(verdef_strings), def_index_map,
          sizeof(def_index_map)) && def_index_map[2] == 1, 1);
  uint16_t defined_index = 0;
  failures += expect("VERDEF: resolve exact name and hash",
      vex_elf_find_verdef(verdef_blob, sizeof(verdef_blob), 1,
          verdef_strings, sizeof(verdef_strings), vd.hash, "VER_1", &defined_index) &&
          defined_index == 2, 1);
  vd.hash ^= 1u;
  memcpy(verdef_blob, &vd, sizeof(vd));
  failures += expect("VERDEF: reject mismatched primary-name hash",
      vex_elf_validate_verdef(verdef_blob, sizeof(verdef_blob), 1,
          verdef_strings, sizeof(verdef_strings)), 0);
  vd.hash = vex_elf_version_hash(verdef_strings);
  vd.flags = 1u;
  memcpy(verdef_blob, &vd, sizeof(vd));
  vd.flags = 0;
  vd.index = 0x7f02u;
  memcpy(verdef_blob, &vd, sizeof(vd));
  failures += expect("VERDEF: accept highest non-reserved index range",
      vex_elf_validate_verdef(verdef_blob, sizeof(verdef_blob), 1,
          verdef_strings, sizeof(verdef_strings)), 1);
  vd.index = 0xff02u;
  memcpy(verdef_blob, &vd, sizeof(vd));
  failures += expect("VERDEF: reject reserved raw index",
      vex_elf_validate_verdef(verdef_blob, sizeof(verdef_blob), 1,
          verdef_strings, sizeof(verdef_strings)), 0);
  vd.index = 2;
  vd.flags = 1u;
  memcpy(verdef_blob, &vd, sizeof(vd));
  failures += expect("VERDEF: reject BASE flag on non-base index",
      vex_elf_validate_verdef(verdef_blob, sizeof(verdef_blob), 1,
          verdef_strings, sizeof(verdef_strings)), 0);
  failures += expect("GNU hash: empty bucket", vex_elf_gnu_hash_bucket_valid(0, 7), 1);
  failures += expect("GNU hash: first hashed symbol", vex_elf_gnu_hash_bucket_valid(7, 7), 1);
  failures += expect("GNU hash: later hashed symbol", vex_elf_gnu_hash_bucket_valid(11, 7), 1);
  failures += expect("GNU hash: reject bucket before symoffset", vex_elf_gnu_hash_bucket_valid(6, 7), 0);
  ElfW(Ehdr) eh;
  ElfW(Phdr) phdr[3];

  /* No RELRO is valid. */
  init_image(&eh, phdr);
  failures += expect("4K: no RELRO", validate(&eh, phdr, 0x1000), 1);

  /* PT_DYNAMIC must refer to the same bytes as its containing PT_LOAD. */
  init_image(&eh, phdr);
  phdr[1].p_offset += 0x10;
  failures += expect("4K: reject PT_DYNAMIC file/vaddr mismatch",
      validate(&eh, phdr, 0x1000), 0);

  init_image(&eh, phdr);
  phdr[1].p_offset = 0x6ff8;
  phdr[1].p_vaddr = 0x6ff8;
  phdr[1].p_filesz = 2 * sizeof(ElfW(Dyn));
  phdr[1].p_memsz = phdr[1].p_filesz;
  failures += expect("4K: reject PT_DYNAMIC outside file-backed PT_LOAD",
      validate(&eh, phdr, 0x1000), 0);
 
  /* TLS requires a module registration path this mapper does not implement. */
  init_image(&eh, phdr);
  eh.e_phnum = 3;
  phdr[2].p_type = PT_TLS;
  phdr[2].p_vaddr = 0x5000;
  phdr[2].p_filesz = 0x100;
  phdr[2].p_memsz = 0x200;
  phdr[2].p_align = 0x10;
  failures += expect("4K: reject PT_TLS", validate(&eh, phdr, 0x1000), 0);

  /* RELRO ending on a runtime page boundary is valid. */
  init_image(&eh, phdr);
  eh.e_phnum = 3;
  phdr[2].p_type = PT_GNU_RELRO;
  phdr[2].p_vaddr = 0x5000;
  phdr[2].p_memsz = 0x1000;
  failures += expect("4K: page-aligned RELRO end", validate(&eh, phdr, 0x1000), 1);

  /* Rounding the end upward would freeze ordinary writable data. */
  init_image(&eh, phdr);
  eh.e_phnum = 3;
  phdr[2].p_type = PT_GNU_RELRO;
  phdr[2].p_vaddr = 0x5000;
  phdr[2].p_memsz = 0x800;
  failures += expect("4K: reject RELRO before writable tail", validate(&eh, phdr, 0x1000), 0);

  /* An unaligned RELRO end is safe when it is exactly the PT_LOAD end. */
  init_image(&eh, phdr);
  phdr[0].p_memsz = 0x3800;
  eh.e_phnum = 3;
  phdr[2].p_type = PT_GNU_RELRO;
  phdr[2].p_vaddr = 0x7000;
  phdr[2].p_memsz = 0x800;
  failures += expect("4K: unaligned RELRO at PT_LOAD end", validate(&eh, phdr, 0x1000), 1);

  /* A partial leading page is accepted only at the PT_LOAD's own start. */
  init_image(&eh, phdr);
  phdr[0].p_offset = 0x4800;
  phdr[0].p_vaddr = 0x4800;
  phdr[0].p_filesz = 0x2800;
  phdr[0].p_memsz = 0x3800;
  phdr[1].p_offset = 0x4900;
  phdr[1].p_vaddr = 0x4900;
  eh.e_phnum = 3;
  phdr[2].p_type = PT_GNU_RELRO;
  phdr[2].p_vaddr = 0x4800;
  phdr[2].p_memsz = 0x800;
  failures += expect("4K: RELRO starts at PT_LOAD start", validate(&eh, phdr, 0x1000), 1);

  init_image(&eh, phdr);
  eh.e_phnum = 3;
  phdr[2].p_type = PT_GNU_RELRO;
  phdr[2].p_vaddr = 0x4800;
  phdr[2].p_memsz = 0x800;
  failures += expect("4K: reject partial leading page", validate(&eh, phdr, 0x1000), 0);

  /* A 16K-aligned ELF layout must validate under a 16K page size. */
  init_image(&eh, phdr);
  phdr[0].p_align = 0x4000;
  phdr[0].p_memsz = 0x8000;
  phdr[0].p_filesz = 0x6000;
  phdr[0].p_offset = 0x4000;
  phdr[0].p_vaddr = 0x4000;
  phdr[1].p_offset = 0x4100;
  phdr[1].p_vaddr = 0x4100;
  eh.e_phnum = 3;
  phdr[2].p_type = PT_GNU_RELRO;
  phdr[2].p_vaddr = 0x8000;
  phdr[2].p_memsz = 0x4000;
  failures += expect("16K: aligned ELF and RELRO", validate(&eh, phdr, 0x4000), 1);

  if (failures != 0) {
    fprintf(stderr, "%d ELF validation test(s) failed\n", failures);
    return EXIT_FAILURE;
  }
  puts("All ELF validation tests passed.");
  return EXIT_SUCCESS;
}
