/* SPDX-License-Identifier: AGPL-3.0-only
 * /data/adb/modules/rezygisk/tests/host/test_elf_version.c
 */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "vex_elf_version.h"
int main(void) {
  const char strings[] = "\0libc.so\0GLIBC_2.17\0VER_1\0";
  struct vex_elf_vernaux na = { .hash=0, .other=2, .name=9, .next=0 };
  na.hash = vex_elf_version_hash(strings + na.name);
  struct vex_elf_verneed nd = { .version=1, .count=1, .file=1, .aux=sizeof(nd), .next=0 };
  uint8_t need[sizeof(nd)+sizeof(na)];
  memcpy(need,&nd,sizeof(nd)); memcpy(need+sizeof(nd),&na,sizeof(na));
  assert(vex_elf_validate_verneed(need,sizeof(need),1,strings,sizeof(strings)));
  na.name=UINT32_MAX; memcpy(need+sizeof(nd),&na,sizeof(na));
  assert(!vex_elf_validate_verneed(need,sizeof(need),1,strings,sizeof(strings)));
  struct vex_elf_verdaux da = { .name=20, .next=0 };
  struct vex_elf_verdef df = { .version=1, .index=2, .count=1, .hash=0, .aux=sizeof(df), .next=0 };
  df.hash = vex_elf_version_hash(strings + da.name);
  uint8_t def[sizeof(df)+sizeof(da)];
  memcpy(def,&df,sizeof(df)); memcpy(def+sizeof(df),&da,sizeof(da));
  assert(vex_elf_validate_verdef(def,sizeof(def),1,strings,sizeof(strings)));
  df.index=1; memcpy(def,&df,sizeof(df));
  assert(!vex_elf_validate_verdef(def,sizeof(def),1,strings,sizeof(strings)));
  df.flags=1; memcpy(def,&df,sizeof(df));
  assert(vex_elf_validate_verdef(def,sizeof(def),1,strings,sizeof(strings)));
  uint16_t vs[]={0,1,2,(uint16_t)(0x8000u|2u),0x7f00u};
  assert(vex_elf_validate_versym(vs,sizeof(vs),5));
  uint16_t version_index=0; bool hidden=false;
  assert(vex_elf_versym_index(vs,sizeof(vs),5,3,&version_index,&hidden));
  assert(version_index==2 && hidden);
  assert(vex_elf_versym_index(vs,sizeof(vs),5,4,&version_index,&hidden));
  assert(version_index==0x7f00u && !hidden);
  uint16_t reserved_versym=0xff00u;
  assert(!vex_elf_validate_versym(&reserved_versym,sizeof(reserved_versym),1));
  assert(!vex_elf_versym_index(&reserved_versym,sizeof(reserved_versym),1,0,
                               &version_index,&hidden));
  uint16_t hidden_global=0x8001u;
  assert(!vex_elf_validate_versym(&hidden_global,sizeof(hidden_global),1));
  assert(!vex_elf_versym_index(&hidden_global,sizeof(hidden_global),1,0,
                               &version_index,&hidden));
  assert(!vex_elf_validate_versym(vs,sizeof(vs)-1,5));
  assert(!vex_elf_validate_versym(NULL,0,1));

  na.name=9; memcpy(need+sizeof(nd),&na,sizeof(na));
  struct vex_elf_version_requirement req;
  assert(vex_elf_find_verneed(need,sizeof(need),1,strings,sizeof(strings),2,&req));
  assert(req.file_offset==1 && req.name_offset==9 && req.hash==na.hash);
  assert(!vex_elf_find_verneed(need,sizeof(need),1,strings,sizeof(strings),3,&req));
  const char defstrings[] = "\0libc.so\0GLIBC_2.17\0VER_1\0";
  df.index=3; df.flags=0; da.name=9; df.hash=vex_elf_version_hash(defstrings + da.name);
  memcpy(def,&df,sizeof(df)); memcpy(def+sizeof(df),&da,sizeof(da));
  uint16_t def_index=0;
  assert(vex_elf_find_verdef(def,sizeof(def),1,defstrings,sizeof(defstrings),
                             df.hash,"GLIBC_2.17",&def_index));
  assert(def_index==3);
  assert(!vex_elf_find_verdef(def,sizeof(def),1,defstrings,sizeof(defstrings),
                              df.hash ^ 1u,"GLIBC_2.17",&def_index));

  /* Provider-side version selection policy: explicit old versions may be hidden,
   * while unversioned lookups must select only the public default version. */
  assert(vex_elf_symbol_binding_exported(1)); /* GLOBAL */
  assert(vex_elf_symbol_binding_exported(2)); /* WEAK */
  assert(!vex_elf_symbol_binding_exported(0)); /* LOCAL */
  assert(vex_elf_symbol_visibility_exported(0)); /* DEFAULT */
  assert(vex_elf_symbol_visibility_exported(3)); /* PROTECTED */
  assert(!vex_elf_symbol_visibility_exported(2)); /* HIDDEN */
  assert(vex_elf_symbol_type_lookup_supported(0)); /* NOTYPE */
  assert(vex_elf_symbol_type_lookup_supported(1)); /* OBJECT */
  assert(vex_elf_symbol_type_lookup_supported(2)); /* FUNC */
  assert(!vex_elf_symbol_type_lookup_supported(6)); /* TLS */
  assert(!vex_elf_symbol_type_lookup_supported(10)); /* GNU_IFUNC */

  /* Exact version lookup is hash+name+index; hidden versions remain callable
   * through an explicit version reference. */
  assert(vex_elf_symbol_version_matches(true, (uint16_t)(0x8000u | 4u),
      4, 0x1234u, "VER_OLD", true, 0x1234u, "VER_OLD"));
  assert(!vex_elf_symbol_version_matches(true, (uint16_t)(0x8000u | 4u),
      4, 0x1234u, "VER_OLD", true, 0x9999u, "VER_OLD"));
  assert(!vex_elf_symbol_version_matches(true, (uint16_t)(0x8000u | 4u),
      4, 0x1234u, "VER_OLD", true, 0x1234u, "VER_OTHER"));
  assert(!vex_elf_symbol_version_matches(true, 5u,
      4, 0x1234u, "VER_OLD", true, 0x1234u, "VER_OLD"));

  /* Unversioned resolution sees global/index-1 and non-hidden default
   * versions only; it must not select non-default/hidden historical entries. */
  assert(vex_elf_symbol_version_matches(true, 1u, 0, 0, NULL,
      false, 0, NULL));
  assert(vex_elf_symbol_version_matches(true, 4u, 4, 0x1234u, "VER_NEW",
      false, 0, NULL));
  assert(!vex_elf_symbol_version_matches(true, (uint16_t)(0x8000u | 4u),
      4, 0x1234u, "VER_OLD", false, 0, NULL));
  assert(!vex_elf_symbol_version_matches(false, 0, 0, 0, NULL,
      true, 0x1234u, "VER_OLD"));
  assert(vex_elf_symbol_version_matches(false, 0, 0, 0, NULL,
      false, 0, NULL));


  /* Bionic behavior: resolve a provider version by hash+name, or use the
   * global index when the provider does not define the requested version. */
  assert(vex_elf_find_verdef_or_global(def,sizeof(def),1,defstrings,
      sizeof(defstrings),df.hash,"GLIBC_2.17",&def_index));
  assert(def_index==3);
  assert(vex_elf_find_verdef_or_global(def,sizeof(def),1,defstrings,
      sizeof(defstrings),df.hash ^ 1u,"GLIBC_2.17",&def_index));
  assert(def_index==1);

  /* A provider with no VERSYM table imposes no version constraint. */
  assert(vex_elf_bionic_version_matches(false,0,true,3));
  /* Explicit versions compare the masked index, including hidden versions. */
  assert(vex_elf_bionic_version_matches(true,(uint16_t)(0x8000u|3u),true,3));
  assert(!vex_elf_bionic_version_matches(true,4u,true,3));
  /* Missing VERDEF falls back only to VER_NDX_GLOBAL, never another version. */
  assert(vex_elf_bionic_version_matches(true,1u,true,1));
  assert(!vex_elf_bionic_version_matches(true,3u,true,1));
  /* Plain lookups accept any non-hidden version, but skip hidden versions. */
  assert(vex_elf_bionic_version_matches(true,3u,false,0));
  assert(!vex_elf_bionic_version_matches(true,(uint16_t)(0x8000u|3u),false,0));

  puts("test_elf_version: all tests passed"); return 0;
}
