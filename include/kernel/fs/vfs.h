#ifndef MIN_KERNEL_FS_VFS_H
#define MIN_KERNEL_FS_VFS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define VFS_NAME_MAX 64

typedef enum {
    VFS_FILE = 0,
    VFS_DIRECTORY
} vfs_node_type_t;

typedef struct vfs_node {
    char name[VFS_NAME_MAX];
    vfs_node_type_t type;
    size_t size;
    size_t capacity;
    uint8_t *data;
    struct vfs_node *parent;
    struct vfs_node *children;
    struct vfs_node *next_sibling;
} vfs_node_t;

bool vfs_init(void);
vfs_node_t *vfs_root(void);
vfs_node_t *vfs_lookup(const char *path);
vfs_node_t *vfs_mkdir(const char *path);
vfs_node_t *vfs_create(const char *path);
bool vfs_remove(const char *path);
size_t vfs_write(vfs_node_t *node, size_t offset, const void *buf, size_t len);
size_t vfs_read(vfs_node_t *node, size_t offset, void *buf, size_t len);

#endif
