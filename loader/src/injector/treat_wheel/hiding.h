#ifndef HIDING_H
#define HIDING_H

#include <jni.h>
#include <stdint.h>

int do_gsi_hiding(JNIEnv *env);
int do_zygote_mountinfo_leak_hiding(JNIEnv *env);
int do_revanced_mounts_umount(JNIEnv *env, const char *process_name);
int do_custom_font_loading(JNIEnv *env);
int do_denylist_logic_inversion(JNIEnv *env, uint32_t flags);
int do_atexit_hiding(JNIEnv *env);
int do_frida_hiding(JNIEnv *env);

#endif /* HIDING_H */
