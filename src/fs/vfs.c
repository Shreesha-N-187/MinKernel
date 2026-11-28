#include <kernel/fs/vfs.h>
#include <kernel/mm/heap.h>
#include <kernel/sync/sync.h>

static vfs_node_t *root_node = NULL;
static mutex_t vfs_mutex;

static size_t kstrlen(const char *s)
{
    size_t len = 0;
    while (s != NULL && s[len] != '\0') {
        len++;
    }
    return len;
}

static bool kstreq(const char *a, const char *b)
{
    size_t i = 0;
    while (a[i] != '\0' && b[i] != '\0') {
        if (a[i] != b[i]) {
            return false;
        }
        i++;
    }
    return a[i] == b[i];
}

static void kstrcpy_bounded(char *dst, const char *src, size_t max_len)
{
    if (max_len == 0) {
        return;
    }
    size_t i = 0;
    while (i + 1 < max_len && src[i] != '\0') {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

static void kmemcpy(void *dst, const void *src, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; ++i) {
        d[i] = s[i];
    }
}

static vfs_node_t *alloc_node(const char *name, vfs_node_type_t type, vfs_node_t *parent)
{
    vfs_node_t *node = (vfs_node_t *)kzalloc(sizeof(vfs_node_t));
    if (node == NULL) {
        return NULL;
    }
    kstrcpy_bounded(node->name, name, VFS_NAME_MAX);
    node->type = type;
    node->parent = parent;
    return node;
}

static vfs_node_t *find_child(vfs_node_t *dir, const char *name)
{
    if (dir == NULL || dir->type != VFS_DIRECTORY) {
        return NULL;
    }
    vfs_node_t *curr = dir->children;
    while (curr != NULL) {
        if (kstreq(curr->name, name)) {
            return curr;
        }
        curr = curr->next_sibling;
    }
    return NULL;
}

static vfs_node_t *lookup_locked(const char *path)
{
    if (root_node == NULL || path == NULL || path[0] != '/') {
        return NULL;
    }

    vfs_node_t *curr = root_node;
    size_t i = 1;

    while (path[i] != '\0') {
        while (path[i] == '/') {
            i++;
        }
        if (path[i] == '\0') {
            break;
        }

        char component[VFS_NAME_MAX];
        size_t c = 0;
        bool too_long = false;
        while (path[i] != '\0' && path[i] != '/') {
            if (c + 1 < VFS_NAME_MAX) {
                component[c++] = path[i];
            } else {
                too_long = true;
            }
            i++;
        }
        if (too_long) {
            return NULL;
        }
        component[c] = '\0';

        if (kstreq(component, ".")) {
            continue;
        }
        if (kstreq(component, "..")) {
            if (curr->parent != NULL) {
                curr = curr->parent;
            }
            continue;
        }

        curr = find_child(curr, component);
        if (curr == NULL) {
            return NULL;
        }
    }

    return curr;
}

static vfs_node_t *create_entry_locked(const char *path, vfs_node_type_t type)
{
    if (root_node == NULL || path == NULL || path[0] != '/') {
        return NULL;
    }

    size_t len = kstrlen(path);
    while (len > 1 && path[len - 1] == '/') {
        len--;
    }
    if (len <= 1) {
        return NULL;
    }

    size_t last_slash = len - 1;
    while (last_slash > 0 && path[last_slash] != '/') {
        last_slash--;
    }

    char parent_path[256];
    if (last_slash == 0) {
        parent_path[0] = '/';
        parent_path[1] = '\0';
    } else {
        if (last_slash >= sizeof(parent_path)) {
            return NULL;
        }
        kmemcpy(parent_path, path, last_slash);
        parent_path[last_slash] = '\0';
    }

    char name[VFS_NAME_MAX];
    size_t name_len = len - (last_slash + 1);
    if (name_len == 0 || name_len >= VFS_NAME_MAX) {
        return NULL;
    }
    kmemcpy(name, path + last_slash + 1, name_len);
    name[name_len] = '\0';
    if (kstreq(name, ".") || kstreq(name, "..")) {
        return NULL;
    }

    vfs_node_t *parent = lookup_locked(parent_path);
    if (parent == NULL || parent->type != VFS_DIRECTORY) {
        return NULL;
    }

    if (find_child(parent, name) != NULL) {
        return NULL;
    }

    vfs_node_t *node = alloc_node(name, type, parent);
    if (node == NULL) {
        return NULL;
    }

    node->next_sibling = parent->children;
    parent->children = node;
    return node;
}

bool vfs_init(void)
{
    mutex_init(&vfs_mutex);
    root_node = alloc_node("/", VFS_DIRECTORY, NULL);
    return root_node != NULL;
}

vfs_node_t *vfs_root(void)
{
    return root_node;
}

vfs_node_t *vfs_lookup(const char *path)
{
    mutex_lock(&vfs_mutex);
    vfs_node_t *res = lookup_locked(path);
    mutex_unlock(&vfs_mutex);
    return res;
}

vfs_node_t *vfs_mkdir(const char *path)
{
    mutex_lock(&vfs_mutex);
    vfs_node_t *res = create_entry_locked(path, VFS_DIRECTORY);
    mutex_unlock(&vfs_mutex);
    return res;
}

vfs_node_t *vfs_create(const char *path)
{
    mutex_lock(&vfs_mutex);
    vfs_node_t *res = create_entry_locked(path, VFS_FILE);
    mutex_unlock(&vfs_mutex);
    return res;
}

bool vfs_remove(const char *path)
{
    if (root_node == NULL || path == NULL || path[0] != '/') {
        return false;
    }

    mutex_lock(&vfs_mutex);

    vfs_node_t *target = lookup_locked(path);
    if (target == NULL || target == root_node) {
        mutex_unlock(&vfs_mutex);
        return false;
    }
    if (target->type == VFS_DIRECTORY && target->children != NULL) {
        mutex_unlock(&vfs_mutex);
        return false;
    }

    vfs_node_t *parent = target->parent;
    if (parent == NULL) {
        mutex_unlock(&vfs_mutex);
        return false;
    }

    vfs_node_t *prev = NULL;
    vfs_node_t *curr = parent->children;
    while (curr != NULL) {
        if (curr == target) {
            if (prev == NULL) {
                parent->children = curr->next_sibling;
            } else {
                prev->next_sibling = curr->next_sibling;
            }
            break;
        }
        prev = curr;
        curr = curr->next_sibling;
    }

    if (curr == NULL) {
        mutex_unlock(&vfs_mutex);
        return false;
    }

    if (target->data != NULL) {
        kfree(target->data);
        target->data = NULL;
    }
    kfree(target);

    mutex_unlock(&vfs_mutex);
    return true;
}

size_t vfs_write(vfs_node_t *node, size_t offset, const void *buf, size_t len)
{
    if (node == NULL || node->type != VFS_FILE || buf == NULL || len == 0) {
        return 0;
    }

    mutex_lock(&vfs_mutex);

    if (len > ((size_t)-1) - offset) {
        mutex_unlock(&vfs_mutex);
        return 0;
    }

    size_t end_pos = offset + len;
    if (end_pos > node->capacity) {
        size_t new_cap = (node->capacity == 0) ? 64 : node->capacity;
        while (new_cap < end_pos) {
            if (new_cap > ((size_t)-1) / 2) {
                new_cap = end_pos;
                break;
            }
            new_cap *= 2;
        }

        uint8_t *new_data = (uint8_t *)kzalloc(new_cap);
        if (new_data == NULL) {
            mutex_unlock(&vfs_mutex);
            return 0;
        }

        if (node->data != NULL && node->size > 0) {
            kmemcpy(new_data, node->data, node->size);
            kfree(node->data);
        }

        node->data = new_data;
        node->capacity = new_cap;
    }

    if (offset > node->size && node->data != NULL) {
        for (size_t z = node->size; z < offset; ++z) {
            node->data[z] = 0;
        }
    }

    kmemcpy(node->data + offset, buf, len);
    if (end_pos > node->size) {
        node->size = end_pos;
    }

    mutex_unlock(&vfs_mutex);
    return len;
}

size_t vfs_read(vfs_node_t *node, size_t offset, void *buf, size_t len)
{
    if (node == NULL || node->type != VFS_FILE || buf == NULL || len == 0) {
        return 0;
    }

    mutex_lock(&vfs_mutex);

    if (offset >= node->size || node->data == NULL) {
        mutex_unlock(&vfs_mutex);
        return 0;
    }

    size_t available = node->size - offset;
    size_t to_read = (len < available) ? len : available;
    kmemcpy(buf, node->data + offset, to_read);

    mutex_unlock(&vfs_mutex);
    return to_read;
}
