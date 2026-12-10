/* SPDX-License-Identifier: AGPL-3.0-only
 * /data/adb/modules/rezygisk/loader/src/include/elf_image_validation.h
 *
 * Bounds-first ELF image validation shared by the remote loader and host tests.
 * The checks follow Android/Bionic loader invariants; no linker internals are copied.
 */
#ifndef VEX_ELF_IMAGE_VALIDATION_H
#define VEX_ELF_IMAGE_VALIDATION_H

#include <elf.h>
#include <link.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <limits.h>
#include <string.h>

#if defined(__aarch64__)
  #define VEX_ELF_NATIVE_CLASS ELFCLASS64
  #define VEX_ELF_NATIVE_MACHINE EM_AARCH64
#elif defined(__arm__)
  #define VEX_ELF_NATIVE_CLASS ELFCLASS32
  #define VEX_ELF_NATIVE_MACHINE EM_ARM
#elif defined(__x86_64__)
  #define VEX_ELF_NATIVE_CLASS ELFCLASS64
  #define VEX_ELF_NATIVE_MACHINE EM_X86_64
#elif defined(__i386__)
  #define VEX_ELF_NATIVE_CLASS ELFCLASS32
  #define VEX_ELF_NATIVE_MACHINE EM_386
#elif defined(__riscv) && __riscv_xlen == 64
  #define VEX_ELF_NATIVE_CLASS ELFCLASS64
  #define VEX_ELF_NATIVE_MACHINE EM_RISCV
#else
  #error "Unsupported ELF validation target"
#endif

#define VEX_ELF_MAX_PHDRS 4096u
#ifndef STT_GNU_IFUNC
  #define STT_GNU_IFUNC 10
#endif

/* This mapper has no per-thread TLS module registration or IFUNC resolver. */
static inline bool vex_elf_symbol_type_supported(unsigned char type) {
  return type != STT_TLS && type != STT_GNU_IFUNC;
}
/* Undefined dynamic imports support ordinary global and weak binding only. */
static inline bool vex_elf_undefined_symbol_binding_supported(unsigned char binding) {
  return binding == STB_GLOBAL || binding == STB_WEAK;
}

static inline bool vex_elf_has_pt_tls(const ElfW(Phdr) *phdr, size_t phnum) {
  if (!phdr && phnum != 0) return true;
  for (size_t i = 0; i < phnum; ++i)
    if (phdr[i].p_type == PT_TLS) return true;
  return false;
}

/* All architecture-specific R_*_NONE relocation encodings use type zero. */
static inline bool vex_elf_relocation_is_noop(unsigned int type) {
  return type == 0;
}

#ifndef PT_GNU_RELRO
  #define PT_GNU_RELRO 0x6474e552
#endif
#define VEX_ELF_MAX_LOAD_SEGMENTS 64u

static inline bool vex_elf_range_u64(uint64_t limit, uint64_t offset, uint64_t size) {
  return offset <= limit && size <= limit - offset;
}
/* Reject overlapping or overflowing file-backed metadata ranges. */
static inline bool vex_elf_ranges_disjoint_u64(uint64_t a, uint64_t a_size,
                                               uint64_t b, uint64_t b_size) {
  if (a > UINT64_MAX - a_size || b > UINT64_MAX - b_size) return false;
  if (a_size == 0 || b_size == 0) return true;
  return a + a_size <= b || b + b_size <= a;
}

/* GNU hash buckets are zero (empty) or point at/after symoffset. */
static inline bool vex_elf_gnu_hash_bucket_valid(uint32_t bucket,
                                                 uint32_t symoffset) {
  return bucket == 0 || bucket >= symoffset;
}
/* Resolve a defined dynsym value without rebasing SHN_ABS symbols. */
static inline bool vex_elf_symbol_runtime_address(uint16_t section_index,
                                                   uint64_t value,
                                                   uintptr_t load_bias,
                                                   uintptr_t *out_address) {
  if (!out_address || section_index == SHN_UNDEF) return false;
  if (section_index == SHN_ABS) {
    if (value > UINTPTR_MAX) return false;
    *out_address = (uintptr_t)value;
    return true;
  }
  /* Reserved section indices (COMMON, XINDEX, processor/OS ranges) need
   * metadata this mapper does not implement; do not treat them as offsets. */
  if (section_index >= SHN_LORESERVE || value > UINTPTR_MAX - load_bias)
    return false;
  *out_address = load_bias + (uintptr_t)value;
  return true;
}

static inline bool vex_elf_power_of_two_u64(uint64_t value) {
  return value != 0 && (value & (value - 1)) == 0;
}

static inline bool vex_elf_add_overflow_u64(uint64_t a, uint64_t b, uint64_t *out) {
  if (a > UINT64_MAX - b) return true;
  *out = a + b;
  return false;
}

/* Return a checked page-rounded half-open interval [begin, end). */
static inline bool vex_elf_page_range_u64(uint64_t address, uint64_t size,
                                          uint64_t page_size,
                                          uint64_t *out_begin,
                                          uint64_t *out_end) {
  uint64_t end;
  if (!out_begin || !out_end || !vex_elf_power_of_two_u64(page_size) ||
      vex_elf_add_overflow_u64(address, size, &end) ||
      end > UINT64_MAX - (page_size - 1))
    return false;

  *out_begin = address & ~(page_size - 1);
  *out_end = (end + page_size - 1) & ~(page_size - 1);
  return *out_end >= *out_begin;
}

/* PT_DYNAMIC must describe the same bytes as its containing readable PT_LOAD. */
static inline bool vex_elf_dynamic_matches_load(const ElfW(Phdr) *phdr,
                                                size_t phnum,
                                                const ElfW(Phdr) *dynamic) {
  if (!phdr || !dynamic || dynamic->p_type != PT_DYNAMIC) return false;
  for (size_t i = 0; i < phnum; ++i) {
    const ElfW(Phdr) *load = &phdr[i];
    if (load->p_type != PT_LOAD || (load->p_flags & PF_R) == 0 ||
        dynamic->p_vaddr < load->p_vaddr ||
        dynamic->p_offset < load->p_offset)
      continue;
    uint64_t vaddr_delta = (uint64_t)dynamic->p_vaddr - (uint64_t)load->p_vaddr;
    uint64_t offset_delta = (uint64_t)dynamic->p_offset - (uint64_t)load->p_offset;
    if (vaddr_delta != offset_delta ||
        !vex_elf_range_u64((uint64_t)load->p_memsz, vaddr_delta,
                           (uint64_t)dynamic->p_memsz) ||
        !vex_elf_range_u64((uint64_t)load->p_filesz, offset_delta,
                           (uint64_t)dynamic->p_filesz))
      continue;
    return true;
  }
  return false;
}

static inline bool vex_elf_load_contains(const ElfW(Phdr) *phdr, size_t phnum,
                                         uint64_t address, uint64_t size,
                                         ElfW(Word) required_flags) {
  for (size_t i = 0; i < phnum; ++i) {
    const ElfW(Phdr) *p = &phdr[i];
    if (p->p_type != PT_LOAD || (p->p_flags & required_flags) != required_flags) continue;
    if (address < (uint64_t)p->p_vaddr) continue;
    if (vex_elf_range_u64((uint64_t)p->p_memsz,
                          address - (uint64_t)p->p_vaddr, size))
      return true;
  }
  return false;
}

/*
 * Validate all file-backed and virtual ranges before the remote mapper issues MAP_FIXED.
 * Returns a page-aligned [low, high) image span. PT_LOAD count is capped to the mapper's
 * fixed protection table; unsupported or malformed layouts fail closed.
 */
static inline bool vex_elf_validate_layout(const ElfW(Ehdr) *eh,
                                           const ElfW(Phdr) *phdr,
                                           uint64_t file_size, size_t page_size,
                                           ElfW(Addr) *out_low, size_t *out_map_size) {
  if (!eh || !phdr || !out_low || !out_map_size ||
      !vex_elf_power_of_two_u64(page_size) || page_size < 4096)
    return false;

  if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0 ||
      eh->e_ident[EI_CLASS] != VEX_ELF_NATIVE_CLASS ||
      eh->e_ident[EI_DATA] != ELFDATA2LSB ||
      eh->e_ident[EI_VERSION] != EV_CURRENT ||
      eh->e_version != EV_CURRENT || eh->e_type != ET_DYN ||
      eh->e_machine != VEX_ELF_NATIVE_MACHINE ||
      eh->e_ehsize != sizeof(ElfW(Ehdr)) ||
      eh->e_phentsize != sizeof(ElfW(Phdr)) ||
      eh->e_phnum == 0 || eh->e_phnum > VEX_ELF_MAX_PHDRS)
    return false;

  const uint64_t phdr_bytes = (uint64_t)eh->e_phnum * sizeof(ElfW(Phdr));
  if (eh->e_phoff % _Alignof(ElfW(Phdr)) != 0 ||
      !vex_elf_range_u64(file_size, (uint64_t)eh->e_phoff, phdr_bytes))
    return false;

  const uint64_t address_max = (uint64_t)(ElfW(Addr))~(ElfW(Addr))0;
  uint64_t low = UINT64_MAX;
  uint64_t high = 0;
  size_t load_count = 0;
  size_t dynamic_count = 0;
  const ElfW(Phdr) *dynamic = NULL;

  for (size_t i = 0; i < eh->e_phnum; ++i) {
    const ElfW(Phdr) *p = &phdr[i];

    /* This remote mapper has no TLS module/DTV registration path. */
    if (p->p_type == PT_TLS) return false;

    if (p->p_type == PT_DYNAMIC) {
      ++dynamic_count;
      dynamic = p;
      if (p->p_filesz == 0 || p->p_filesz > p->p_memsz ||
          p->p_filesz % sizeof(ElfW(Dyn)) != 0 ||
          !vex_elf_range_u64(file_size, (uint64_t)p->p_offset, (uint64_t)p->p_filesz))
        return false;
    }

    /*
     * PT_GNU_RELRO is protected at kernel page granularity. It must be
     * byte-contained in one writable PT_LOAD, and rounding its end upward
     * must not make following writable data read-only.
     */
    if (p->p_type == PT_GNU_RELRO && p->p_memsz != 0) {
      uint64_t relro_end = 0;
      uint64_t relro_begin_page = 0, relro_end_page = 0;
      if (vex_elf_add_overflow_u64((uint64_t)p->p_vaddr,
                                  (uint64_t)p->p_memsz, &relro_end) ||
          relro_end > address_max ||
          !vex_elf_page_range_u64((uint64_t)p->p_vaddr,
                                  (uint64_t)p->p_memsz,
                                  (uint64_t)page_size,
                                  &relro_begin_page, &relro_end_page))
        return false;

      bool covered_by_writable_load = false;
      for (size_t j = 0; j < eh->e_phnum; ++j) {
        const ElfW(Phdr) *load = &phdr[j];
        if (load->p_type != PT_LOAD || load->p_memsz == 0 ||
            (load->p_flags & PF_W) == 0)
          continue;

        uint64_t load_end = 0;
        uint64_t load_begin_page = 0, load_end_page = 0;
        if (vex_elf_add_overflow_u64((uint64_t)load->p_vaddr,
                                    (uint64_t)load->p_memsz, &load_end) ||
            !vex_elf_page_range_u64((uint64_t)load->p_vaddr,
                                    (uint64_t)load->p_memsz,
                                    (uint64_t)page_size,
                                    &load_begin_page, &load_end_page))
          return false;

        /* Byte-level containment: don't accept a neighboring segment's padding. */
        if ((uint64_t)p->p_vaddr < (uint64_t)load->p_vaddr ||
            relro_end > load_end)
          continue;

        /*
         * Rounding the RELRO start down also protects the first partial page.
         * That partial page is safe only when it is just the PT_LOAD's leading
         * file-page padding, or when RELRO itself starts on a page boundary.
         */
        if (((uint64_t)p->p_vaddr % (uint64_t)page_size) != 0 &&
            (uint64_t)p->p_vaddr != (uint64_t)load->p_vaddr)
          return false;

        /* Page-level containment is required by the later mprotect call. */
        if (relro_begin_page < load_begin_page || relro_end_page > load_end_page)
          return false;

        /*
         * If writable bytes follow RELRO in the same PT_LOAD, its end must
         * be page-aligned. Otherwise mprotect would freeze those bytes too.
         * If RELRO ends exactly at PT_LOAD end, the final partial page is safe.
         */
        if ((relro_end % (uint64_t)page_size) != 0 && relro_end != load_end)
          return false;

        covered_by_writable_load = true;
        break;
      }
      if (!covered_by_writable_load) return false;
    }

    if (p->p_type != PT_LOAD) continue;
    if (p->p_filesz > p->p_memsz ||
        !vex_elf_range_u64(file_size, (uint64_t)p->p_offset, (uint64_t)p->p_filesz) ||
        ((p->p_flags & (PF_W | PF_X)) == (PF_W | PF_X)))
      return false;

    if (p->p_align > 1 &&
        (!vex_elf_power_of_two_u64((uint64_t)p->p_align) ||
         (uint64_t)p->p_vaddr % (uint64_t)p->p_align !=
             (uint64_t)p->p_offset % (uint64_t)p->p_align))
      return false;

    if ((uint64_t)p->p_vaddr % page_size != (uint64_t)p->p_offset % page_size)
      return false;

    if (p->p_memsz == 0) continue;

    uint64_t end;
    if (vex_elf_add_overflow_u64((uint64_t)p->p_vaddr, (uint64_t)p->p_memsz, &end) ||
        end > address_max || end > address_max - (page_size - 1))
      return false;

    /* Byte-overlapping PT_LOAD segments are malformed and can alias relocations. */
    for (size_t j = 0; j < i; ++j) {
      const ElfW(Phdr) *other = &phdr[j];
      if (other->p_type != PT_LOAD || other->p_memsz == 0) continue;
      const uint64_t other_start = (uint64_t)other->p_vaddr;
      uint64_t other_end;
      if (vex_elf_add_overflow_u64(other_start, (uint64_t)other->p_memsz, &other_end))
        return false;
      if ((uint64_t)p->p_vaddr < other_end && other_start < end) return false;
    }

    uint64_t begin = 0, rounded_end = 0;
    if (!vex_elf_page_range_u64((uint64_t)p->p_vaddr,
                                (uint64_t)p->p_memsz,
                                (uint64_t)page_size,
                                &begin, &rounded_end))
      return false;

    /*
     * The remote mapper uses MAP_FIXED per PT_LOAD. Byte-disjoint segments
     * can still occupy the same kernel page (especially with larger pages).
     * Reject such layouts rather than letting a later mapping overwrite an
     * earlier segment or silently merge incompatible permissions.
     */
    for (size_t j = 0; j < i; ++j) {
      const ElfW(Phdr) *other = &phdr[j];
      if (other->p_type != PT_LOAD || other->p_memsz == 0) continue;

      uint64_t other_begin = 0, other_end = 0;
      if (!vex_elf_page_range_u64((uint64_t)other->p_vaddr,
                                  (uint64_t)other->p_memsz,
                                  (uint64_t)page_size,
                                  &other_begin, &other_end))
        return false;

      if (begin < other_end && other_begin < rounded_end)
        return false;
    }

    if (begin < low) low = begin;
    if (rounded_end > high) high = rounded_end;
    if (++load_count > VEX_ELF_MAX_LOAD_SEGMENTS) return false;
  }

  if (dynamic_count != 1 || load_count == 0 || high <= low ||
      high - low > SIZE_MAX || dynamic == NULL ||
      !vex_elf_dynamic_matches_load(phdr, eh->e_phnum, dynamic))
    return false;

  *out_low = (ElfW(Addr))low;
  *out_map_size = (size_t)(high - low);
  return true;
}

#endif /* VEX_ELF_IMAGE_VALIDATION_H */
