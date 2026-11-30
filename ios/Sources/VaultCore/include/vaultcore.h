#ifndef VAULTCORE_H
#define VAULTCORE_H

#include <stdbool.h>
#include <stdint.h>

// The Rust core in ios/core. Each new state arrives as JSON on `publish`, on a background
// thread. The text is valid only during the call.
typedef void (*vc_publish_fn)(const char *snapshot_json, void *context);

typedef struct vc_handle vc_handle;

// `device_key` points to the 32 bytes of the device key. The core copies them. Null when an
// argument is not valid.
vc_handle *vc_start(const char *dir, const char *device_name, const uint8_t *device_key, vc_publish_fn publish, void *context);

// For example {"op":"approve","id":"..."}. False when the command is not valid.
bool vc_send(vc_handle *handle, const char *command_json);

#endif
