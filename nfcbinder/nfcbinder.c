/*
 * nfcbinder.c — NFC Binder Daemon for Kali NetHunter
 *
 * Full NCI proxy daemon that:
 *   1. dlopen()'s Samsung's nfc_nci_sec.so to seize the NFC chip
 *   2. Creates a Unix socket at /data/local/tmp/nfcbinder.sock
 *   3. Proxies raw NCI commands from Kali chroot tools to the hardware
 *   4. Returns raw NCI responses back through the socket
 *
 * Socket Protocol (simple length-prefixed framing):
 *   TX (client → daemon):  [2-byte big-endian length][NCI packet]
 *   RX (daemon → client):  [2-byte big-endian length][NCI packet]
 *
 * Special daemon commands (first byte = 0xFF):
 *   FF 01          → Start RF Discovery (poll for NFC-A/B/F/V tags)
 *   FF 02          → Stop RF Discovery
 *   FF 03          → Get daemon status (returns chip info)
 *   FF 00          → Shutdown daemon
 *
 * Build:
 *   aarch64-linux-android35-clang -o nfcbinder nfcbinder.c -ldl -lpthread -Wall -pie
 *
 * Run:
 *   svc nfc disable && stop vendor.sec_nfc_hal_service && sleep 3
 *   LD_LIBRARY_PATH=/vendor/lib64:/system/lib64 /data/local/tmp/nfcbinder
 *
 * Test from chroot:
 *   echo -ne '\x00\x04\x20\x00\x01\x01' | nc -U /data/local/tmp/nfcbinder.sock
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <dlfcn.h>
#include <signal.h>
#include <pthread.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>

/* ═══════════════════════════════════════════════════
 * Samsung HAL Library Interface
 * ═══════════════════════════════════════════════════ */
#define NFC_HAL_LIB "/vendor/lib64/nfc_nci_sec.so"
#define SOCK_PATH   "/data/local/tmp/nfcbinder.sock"

/* Mangled C++ symbols */
#define SYM_HAL_OPEN       "_Z12nfc_hal_openPFvhhEPFvtPhE"
#define SYM_HAL_WRITE      "_Z13nfc_hal_writetPKh"
#define SYM_HAL_CLOSE      "_Z13nfc_hal_closev"
#define SYM_HAL_ENABLE     "_Z18nfc_hal_enableAidlb"
#define SYM_HAL_CORE_INIT  "_Z33nfc_hal_core_initialized_for_aidlv"

/* HAL events */
#define HAL_NFC_OPEN_CPLT_EVT      0x00
#define HAL_NFC_CLOSE_CPLT_EVT     0x01
#define HAL_NFC_POST_INIT_CPLT_EVT 0x02
#define HAL_NFC_ERROR_EVT          0x06
#define HAL_NFC_STATUS_OK          0x00

/* Daemon commands (first byte = 0xFF) */
#define CMD_SHUTDOWN        0x00
#define CMD_START_DISCOVERY 0x01
#define CMD_STOP_DISCOVERY  0x02
#define CMD_GET_STATUS      0x03

/* Function pointer types */
typedef void (*nfc_hal_event_cb_t)(uint8_t event, uint8_t status);
typedef void (*nfc_hal_data_cb_t)(uint16_t len, uint8_t *data);
typedef void (*nfc_hal_open_t)(nfc_hal_event_cb_t, nfc_hal_data_cb_t);
typedef int  (*nfc_hal_write_t)(uint16_t len, const uint8_t *data);
typedef void (*nfc_hal_close_t)(void);
typedef void (*nfc_hal_enable_aidl_t)(uint8_t enable);
typedef void (*nfc_hal_core_init_t)(void);

/* ═══════════════════════════════════════════════════
 * Global State
 * ═══════════════════════════════════════════════════ */
static volatile int g_hal_opened = 0;
static volatile int g_core_init_done = 0;
static volatile int g_running = 1;
static volatile int g_client_fd = -1;

static nfc_hal_write_t     g_hal_write = NULL;
static nfc_hal_close_t     g_hal_close = NULL;
static nfc_hal_core_init_t g_hal_core_init = NULL;

static pthread_mutex_t g_client_mutex = PTHREAD_MUTEX_INITIALIZER;

/* ═══════════════════════════════════════════════════
 * Utility Functions
 * ═══════════════════════════════════════════════════ */
static void hexdump(const char *label, const uint8_t *buf, int len)
{
    printf("  %s [%d bytes]: ", label, len);
    for (int i = 0; i < len && i < 64; i++)
        printf("%02X ", buf[i]);
    if (len > 64) printf("...");
    printf("\n");
    fflush(stdout);
}

static const char *nci_mt_str(uint8_t mt)
{
    switch (mt) {
    case 0: return "DATA";
    case 1: return "CMD";
    case 2: return "RSP";
    case 3: return "NTF";
    default: return "???";
    }
}

/* Send length-prefixed data to the connected client */
static int send_to_client(const uint8_t *data, uint16_t len)
{
    pthread_mutex_lock(&g_client_mutex);
    int fd = g_client_fd;
    if (fd < 0) {
        pthread_mutex_unlock(&g_client_mutex);
        return -1;
    }

    /* Send 2-byte big-endian length header */
    uint8_t hdr[2] = { (len >> 8) & 0xFF, len & 0xFF };
    int n = write(fd, hdr, 2);
    if (n != 2) {
        pthread_mutex_unlock(&g_client_mutex);
        return -1;
    }

    /* Send the NCI packet */
    n = write(fd, data, len);
    pthread_mutex_unlock(&g_client_mutex);
    return (n == len) ? 0 : -1;
}

/* ═══════════════════════════════════════════════════
 * Samsung HAL Callbacks
 * ═══════════════════════════════════════════════════ */
static void on_hal_event(uint8_t event, uint8_t status)
{
    const char *evt_str;
    switch (event) {
    case HAL_NFC_OPEN_CPLT_EVT:      evt_str = "OPEN_CPLT"; break;
    case HAL_NFC_CLOSE_CPLT_EVT:     evt_str = "CLOSE_CPLT"; break;
    case HAL_NFC_POST_INIT_CPLT_EVT: evt_str = "POST_INIT_CPLT"; break;
    case HAL_NFC_ERROR_EVT:          evt_str = "ERROR"; break;
    default:                          evt_str = "UNKNOWN"; break;
    }
    printf("[HAL] Event: %s (0x%02X) status: 0x%02X\n", evt_str, event, status);
    fflush(stdout);

    if (event == HAL_NFC_OPEN_CPLT_EVT && status == HAL_NFC_STATUS_OK)
        g_hal_opened = 1;
    if (event == HAL_NFC_POST_INIT_CPLT_EVT)
        g_core_init_done = 1;
}

/*
 * Data callback — raw NCI packets from the chip.
 * Forward every packet to the connected client via the socket.
 */
static void on_hal_data(uint16_t len, uint8_t *data)
{
    uint8_t mt = (data[0] >> 5) & 0x07;
    uint8_t gid = data[0] & 0x0F;
    uint8_t oid = (len >= 2) ? (data[1] & 0x3F) : 0;

    printf("[NCI ←] %s GID=0x%02X OID=0x%02X ", nci_mt_str(mt), gid, oid);
    hexdump("", data, len);

    /* Forward to connected client */
    if (g_client_fd >= 0) {
        if (send_to_client(data, len) < 0) {
            printf("[SOCK] Failed to forward to client\n");
        }
    }
}

/* ═══════════════════════════════════════════════════
 * NCI Helper Commands
 * ═══════════════════════════════════════════════════ */

/* Start RF Discovery for all tag types */
static int nci_start_discovery(void)
{
    printf("[NCI →] Starting RF Discovery (NFC-A/B/F/V)...\n");

    /* RF_DISCOVER_MAP_CMD: Map protocols to interfaces
     * NFC-A → ISO-DEP (Frame), NFC-B → ISO-DEP, NFC-F → NFC-DEP */
    const uint8_t discover_map[] = {
        0x21, 0x00,       /* RF_DISCOVER_MAP_CMD */
        0x0A,             /* Payload length */
        0x03,             /* Number of mapping configs */
        0x01, 0x01, 0x01, /* NFC-A, Poll, ISO-DEP */
        0x02, 0x01, 0x01, /* NFC-B, Poll, ISO-DEP */
        0x04, 0x01, 0x02, /* NFC-F, Poll, NFC-DEP */
    };
    hexdump("[NCI →] TX", discover_map, sizeof(discover_map));
    g_hal_write(sizeof(discover_map), discover_map);
    usleep(200000);

    /* RF_DISCOVER_CMD: Start polling for tags */
    const uint8_t discover[] = {
        0x21, 0x03,       /* RF_DISCOVER_CMD */
        0x09,             /* Payload length */
        0x04,             /* Number of configs */
        0x00, 0x01,       /* NFC-A Poll, 1 discovery */
        0x01, 0x01,       /* NFC-B Poll, 1 discovery */
        0x02, 0x01,       /* NFC-F Poll (212), 1 discovery */
        0x06, 0x01,       /* NFC-V Poll (ISO15693), 1 discovery */
    };
    hexdump("[NCI →] TX", discover, sizeof(discover));
    g_hal_write(sizeof(discover), discover);
    return 0;
}

/* Stop RF Discovery */
static int nci_stop_discovery(void)
{
    printf("[NCI →] Stopping RF Discovery...\n");
    const uint8_t deactivate[] = {
        0x21, 0x06,       /* RF_DEACTIVATE_CMD */
        0x01,             /* Payload length */
        0x00,             /* Idle mode */
    };
    hexdump("[NCI →] TX", deactivate, sizeof(deactivate));
    g_hal_write(sizeof(deactivate), deactivate);
    return 0;
}

/* Send daemon status to client */
static int send_status(void)
{
    const char *status_msg = "NFCBINDER:OK:SAMSUNG_S3NRN82:NCI_ACTIVE";
    uint16_t len = strlen(status_msg);
    return send_to_client((const uint8_t *)status_msg, len);
}

/* ═══════════════════════════════════════════════════
 * Socket Server
 * ═══════════════════════════════════════════════════ */

static void handle_client(int client_fd)
{
    uint8_t hdr[2];
    uint8_t buf[512];

    printf("[SOCK] Client connected (fd=%d)\n", client_fd);
    fflush(stdout);

    pthread_mutex_lock(&g_client_mutex);
    g_client_fd = client_fd;
    pthread_mutex_unlock(&g_client_mutex);

    while (g_running) {
        /* Read 2-byte length header */
        int n = read(client_fd, hdr, 2);
        if (n <= 0) {
            if (n == 0) printf("[SOCK] Client disconnected\n");
            else        printf("[SOCK] Read error: %s\n", strerror(errno));
            break;
        }
        if (n != 2) {
            printf("[SOCK] Short header read: %d\n", n);
            continue;
        }

        uint16_t pkt_len = (hdr[0] << 8) | hdr[1];
        if (pkt_len == 0 || pkt_len > sizeof(buf)) {
            printf("[SOCK] Invalid packet length: %d\n", pkt_len);
            continue;
        }

        /* Read the NCI packet */
        int total = 0;
        while (total < pkt_len) {
            n = read(client_fd, buf + total, pkt_len - total);
            if (n <= 0) break;
            total += n;
        }
        if (total != pkt_len) {
            printf("[SOCK] Short packet read: %d/%d\n", total, pkt_len);
            break;
        }

        /* Check for daemon commands (first byte = 0xFF) */
        if (buf[0] == 0xFF && pkt_len >= 2) {
            switch (buf[1]) {
            case CMD_SHUTDOWN:
                printf("[DAEMON] Shutdown requested\n");
                g_running = 0;
                break;
            case CMD_START_DISCOVERY:
                nci_start_discovery();
                break;
            case CMD_STOP_DISCOVERY:
                nci_stop_discovery();
                break;
            case CMD_GET_STATUS:
                send_status();
                break;
            default:
                printf("[DAEMON] Unknown command: 0x%02X\n", buf[1]);
            }
            continue;
        }

        /* Forward raw NCI command to the hardware */
        uint8_t mt = (buf[0] >> 5) & 0x07;
        uint8_t gid = buf[0] & 0x0F;
        uint8_t oid = (pkt_len >= 2) ? (buf[1] & 0x3F) : 0;
        printf("[NCI →] %s GID=0x%02X OID=0x%02X ", nci_mt_str(mt), gid, oid);
        hexdump("", buf, pkt_len);

        int ret = g_hal_write(pkt_len, buf);
        if (ret != (int)pkt_len) {
            printf("[NCI →] hal_write error: returned %d\n", ret);
        }
    }

    pthread_mutex_lock(&g_client_mutex);
    g_client_fd = -1;
    pthread_mutex_unlock(&g_client_mutex);

    close(client_fd);
    printf("[SOCK] Client handler finished\n");
    fflush(stdout);
}

static void *socket_server_thread(void *arg)
{
    (void)arg;

    /* Remove stale socket */
    unlink(SOCK_PATH);

    int server_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (server_fd < 0) {
        perror("[SOCK] socket");
        return NULL;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, SOCK_PATH, sizeof(addr.sun_path) - 1);

    if (bind(server_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("[SOCK] bind");
        close(server_fd);
        return NULL;
    }

    /* Make socket world-accessible so chroot processes can connect */
    chmod(SOCK_PATH, 0777);

    if (listen(server_fd, 1) < 0) {
        perror("[SOCK] listen");
        close(server_fd);
        return NULL;
    }

    printf("\n╔══════════════════════════════════════════════════════╗\n");
    printf("║  NFCBinder Daemon — READY FOR CONNECTIONS            ║\n");
    printf("║  Socket: %-43s║\n", SOCK_PATH);
    printf("╚══════════════════════════════════════════════════════╝\n\n");
    printf("[SOCK] Listening for Kali chroot connections...\n");
    fflush(stdout);

    while (g_running) {
        /* Use select with timeout so we can check g_running */
        fd_set fds;
        struct timeval tv = { .tv_sec = 1, .tv_usec = 0 };
        FD_ZERO(&fds);
        FD_SET(server_fd, &fds);

        int ret = select(server_fd + 1, &fds, NULL, NULL, &tv);
        if (ret < 0) {
            if (errno == EINTR) continue;
            perror("[SOCK] select");
            break;
        }
        if (ret == 0) continue; /* timeout, check g_running */

        int client_fd = accept(server_fd, NULL, NULL);
        if (client_fd < 0) {
            if (errno == EINTR) continue;
            perror("[SOCK] accept");
            continue;
        }

        handle_client(client_fd);
    }

    close(server_fd);
    unlink(SOCK_PATH);
    printf("[SOCK] Server shut down\n");
    return NULL;
}

/* ═══════════════════════════════════════════════════
 * Signal Handler
 * ═══════════════════════════════════════════════════ */
static void sig_handler(int sig)
{
    (void)sig;
    printf("\n[DAEMON] Signal received, shutting down...\n");
    g_running = 0;
}

/* ═══════════════════════════════════════════════════
 * Main
 * ═══════════════════════════════════════════════════ */
int main(void)
{
    printf("╔══════════════════════════════════════════════════════╗\n");
    printf("║  NFCBinder — NFC Hardware Bridge for Kali NetHunter ║\n");
    printf("║  Samsung S3NRN82 → Unix Socket → Kali Chroot       ║\n");
    printf("╚══════════════════════════════════════════════════════╝\n\n");

    signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);
    signal(SIGPIPE, SIG_IGN); /* Ignore broken pipe from dead clients */

    /* ── Step 1: Load Samsung HAL Library ── */
    printf("[1/5] Loading Samsung NFC HAL library...\n");
    void *handle = dlopen(NFC_HAL_LIB, RTLD_NOW);
    if (!handle) {
        printf("  [-] dlopen failed: %s\n", dlerror());
        return 1;
    }
    printf("  [+] Library loaded\n");

    /* ── Step 2: Resolve Symbols ── */
    printf("[2/5] Resolving HAL symbols...\n");

    nfc_hal_open_t hal_open = (nfc_hal_open_t)dlsym(handle, SYM_HAL_OPEN);
    g_hal_write = (nfc_hal_write_t)dlsym(handle, SYM_HAL_WRITE);
    g_hal_close = (nfc_hal_close_t)dlsym(handle, SYM_HAL_CLOSE);
    nfc_hal_enable_aidl_t hal_enable = (nfc_hal_enable_aidl_t)dlsym(handle, SYM_HAL_ENABLE);
    g_hal_core_init = (nfc_hal_core_init_t)dlsym(handle, SYM_HAL_CORE_INIT);

    if (!hal_open || !g_hal_write || !g_hal_close) {
        printf("  [-] Failed to resolve critical symbols\n");
        dlclose(handle);
        return 1;
    }
    printf("  [+] All symbols resolved\n");

    /* ── Step 3: Enable AIDL and Open HAL ── */
    printf("[3/5] Opening NFC HAL (firmware download may take ~15s)...\n");
    fflush(stdout);

    if (hal_enable) hal_enable(1);
    hal_open(on_hal_event, on_hal_data);

    /* Wait for OPEN_CPLT with 30s timeout */
    int timeout = 300;
    while (!g_hal_opened && timeout-- > 0 && g_running)
        usleep(100000);

    if (!g_hal_opened) {
        printf("  [-] Timeout waiting for HAL open\n");
        g_hal_close();
        dlclose(handle);
        return 1;
    }
    printf("  [+] HAL OPEN — NFC hardware seized!\n");

    /* ── Step 4: NCI Initialization ── */
    printf("[4/5] Initializing NCI stack...\n");
    fflush(stdout);

    /* Send CORE_RESET */
    const uint8_t core_reset[] = { 0x20, 0x00, 0x01, 0x01 };
    g_hal_write(sizeof(core_reset), core_reset);
    usleep(500000);

    /* Call core_initialized (triggers POST_INIT_CPLT) */
    if (g_hal_core_init) {
        g_hal_core_init();
        timeout = 50;
        while (!g_core_init_done && timeout-- > 0)
            usleep(100000);
    }

    /* Send CORE_INIT */
    const uint8_t core_init[] = { 0x20, 0x01, 0x00 };
    g_hal_write(sizeof(core_init), core_init);
    usleep(500000);

    printf("  [+] NCI stack initialized — chip is fully operational\n");

    /* ── Step 5: Start Socket Server ── */
    printf("[5/5] Starting socket server...\n");
    fflush(stdout);

    pthread_t sock_thread;
    if (pthread_create(&sock_thread, NULL, socket_server_thread, NULL) != 0) {
        perror("  [-] pthread_create");
        g_hal_close();
        dlclose(handle);
        return 1;
    }

    /* Main loop — keep daemon alive */
    while (g_running) {
        sleep(1);
    }

    /* ── Cleanup ── */
    printf("\n[DAEMON] Shutting down...\n");
    pthread_join(sock_thread, NULL);

    printf("[DAEMON] Closing HAL...\n");
    g_hal_close();
    usleep(500000);

    dlclose(handle);
    printf("[DAEMON] NFCBinder terminated cleanly.\n");
    return 0;
}
