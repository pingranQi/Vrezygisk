#ifndef TREAT_WHEEL_H
#define TREAT_WHEEL_H

#include <jni.h>
#include <stdint.h>

void treat_wheel_pre(JNIEnv *env, uint32_t process_flags, const char *process_name);
void treat_wheel_post(JNIEnv *env, uint32_t process_flags);

#endif /* TREAT_WHEEL_H */
