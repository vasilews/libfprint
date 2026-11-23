/* fpc_a921.c - Драйвер сканера отпечатков пальцев FPC1260 (10a5:a921) для libfprint
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#define FP_COMPONENT "fpc_a921"

#include "fpi-log.h"
#include "fpi-device.h"
#include "fpi-usb-transfer.h"
#include "fpi-print.h"
#include "fpi-image.h"
#include "fpi-custom-match.h"

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/crypto.h>
#include <string.h>

/* ============== Константы ============== */
#define FPC_VID 0x10A5
#define FPC_PID 0xA921
#define SENSOR_DPI 508.0

/* --- Типы событий (Bulk Events: 12-байтный заголовок <III) --- */
#define EVT_HELLO             0x01 /* Приветствие при подключении */
#define EVT_INIT_RESULT       0x02 /* Результат инициализации (38 байт) */
#define EVT_ARM_RESULT        0x03 /* Результат команды ARM */
#define EVT_DEAD_PIXEL_REPORT 0x04 /* Отчет о битых пикселях */
#define EVT_TLS               0x05 /* Запись TLS (Handshake / Keepalive / AppData) */
#define EVT_FINGER_DWN        0x06 /* Палец обнаружен на сенсоре */
#define EVT_FINGER_UP         0x07 /* Палец убран с сенсора */
#define EVT_IMG               0x08 /* Изображение готово (внутри TLS-туннеля) */
#define EVT_USB_LOGS          0x09 /* Отладочные логи */
#define EVT_TLS_KEY           0x0A /* Ключ TLS */
#define EVT_REFRESH_SENSOR    0x20 /* Состояние сенсора обновлено */

/* --- Команды управления (Vendor Control OUT) --- */
#define CMD_INIT              0x01 /* v=0x01, payload=session_id (4 байта) */
#define CMD_ARM               0x02 /* v=0x01, payload=session_id (4 байта) */
#define CMD_ABORT             0x03 /* v=0x01, прерывание текущей операции */
#define CMD_BOOT0_REQ         0x04 /* Запрос загрузчика (Bootloader) */
#define CMD_TLS_INIT          0x05 /* v=0x01, запуск TLS на устройстве */
#define CMD_TLS_DATA          0x06 /* v=0x01, передача данных TLS (<= 56 байт) */
#define CMD_INDICATE_S_STATE  0x08 /* v=0x10 (S0 wake) или v=0x11 (SX sleep) */
#define CMD_GET_IMG           0x09 /* v=0x00, запрос получения изображения */
#define CMD_GET_DEAD_PIXELS   0x0A /* Запрос карты битых пикселей */
#define CMD_GET_TLS_KEY       0x0B /* Запрос TLS ключа */
#define CMD_GET_KPI           0x0C /* Получение метрик качества */
#define CMD_SET_TLS_KEY       0x0D /* v=0x00, установка 119-байтного запечатанного ключа */
#define CMD_FUSE_DEVICE       0x10 /* Прожиг OTP fuses */
#define CMD_CLR_IMG           0x11 /* v=0x00, очистка буфера изображения */
#define CMD_REFRESH_SENSOR    0x20 /* Обновить состояние сенсора */
#define CMD_GET_FW_VERSION    0x30 /* Получение версии прошивки */
#define CMD_GET_HW_UNIQUE_ID  0x31 /* Получение уникального ID железа */
#define CMD_FLUSH_KEYS        0x32 /* Сброс всех ключей */
#define CMD_GET_STATE         0x50 /* Получение текущего состояния устройства */

/* --- Состояния питания (для CMD_INDICATE_S_STATE) --- */
#define S_STATE_S0_WAKE       0x0010
#define S_STATE_SX_SLEEP      0x0011

/* --- Тайм-ауты (мс) --- */
#define USB_TIMEOUT_MS        5000 /* Тайм-аут для Control команд */
#define FINGER_TIMEOUT_MS     0    /* Время ожидания пальца (0 = без лимита) */
#define IMAGE_TIMEOUT_MS      5000 /* Тайм-аут получения пакета изображения */
#define TLS_TIMEOUT_MS        5000 /* Тайм-аут обмена TLS данными */
#define TLS_KEY_SETTLE_MS     100  /* Время на распаковку ключа устройством */

/* --- Размеры буферов и заголовков --- */
#define FPC_HEADER_SIZE       12   /* Заголовок события: event_id, total_len, status (<III) */
#define IMAGE_HEADER_SIZE     24   /* 12 байт заголовок события + 12 байт метаданных */
#define USB_BULK_BUF_SIZE     4096 /* Максимальный размер пакета для Bulk чтения */
#define TLS_CHUNK_SIZE        56   /* Макс. размер чанка для CMD_TLS_DATA */

/* --- Параметры изображения --- */
#define IMAGE_RAW_WIDTH       64   /* Ширина "сырого" кадра с сенсора */
#define IMAGE_RAW_HEIGHT      176  /* Высота "сырого" кадра */
#define IMAGE_WIDTH           176  /* Ширина после поворота на 90° CCW */
#define IMAGE_HEIGHT          64   /* Высота после поворота */
#define EXPECTED_IMAGE_SIZE   (IMAGE_HEADER_SIZE + (IMAGE_RAW_WIDTH * IMAGE_RAW_HEIGHT))
#define MAX_IMAGE_BUF_SIZE    (EXPECTED_IMAGE_SIZE + 4096)

/* --- USB Endpoint --- */
#define EP_IN                 0x81 /* Входная конечная точка Bulk IN */

/* --- Лимиты и регистрация --- */
#define MAX_HANDSHAKE_ITERATIONS 16
#define MAX_IMAGE_PACKETS        100
#define ENROLL_STAGES            10

/* --- Контроль качества снимков при записи --- */
#define FPC_MIN_IMAGE_VARIANCE   64.0  /* мин. дисперсия уровней серого (stddev >= 8) */
#define FPC_MIN_IMAGE_RANGE      32    /* мин. размах яркости */
#define FPC_MAX_SAMPLE_DIFF      12.0  /* макс. средняя разница с прошлым сэмплом */
#define FPC_MAX_SAMPLE_MATCH_SCORE 30  /* макс. совпадение признаков с прошлым сэмплом */

/* --- Пороги сравнения (аналог img_class->score_threshold из SIGFM) --- */
#define FPC_MIN_KEYPOINTS         15   /* мин. число признаков в снимке */
#define FPC_DEFAULT_MATCH_THRESHOLD FPI_CUSTOM_MATCH_THRESHOLD

/* --- Параметры TLS PSK и запечатывания ключа (Key Sealing) --- */
#define SEAL_MAGIC            0x0DEC0DEDU
#define TLS_PSK_SIZE          32
#define TLS_KEY_PAD_SIZE      16
#define TLS_KEY_BLOB_SIZE     119
static const gchar PSK_IDENTITY[] = "Disum PSK";

/* Набор шифров: @SECLEVEL=0 необходим в OpenSSL 3.x для разрешения plain PSK */
#define TLS_CIPHER_LIST \
  "PSK-AES128-GCM-SHA256:PSK-AES256-GCM-SHA384:PSK-AES128-CBC-SHA256:@SECLEVEL=0"

/* ============== Машина состояний (State Machine) ============== */
typedef enum {
  FPC_STATE_NONE = 0,

  /* --- Инициализация устройства --- */
  FPC_STATE_INIT_SEND_SESSION,  /* CMD_INIT: отправка 4-байтного ID сессии */
  FPC_STATE_INIT_RECV_SESSION,  /* Чтение и проверка EVT_INIT_RESULT */
  FPC_STATE_INIT_INDICATE_S0,   /* CMD_INDICATE_S_STATE (0x10 - S0 Wake) */
  FPC_STATE_INIT_CLEAR_IMAGE,   /* CMD_CLR_IMG: сброс старого буфера */
  FPC_STATE_INIT_SET_TLS_KEY,   /* Генерация PSK, запечатывание и CMD_SET_TLS_KEY */

  /* --- TLS Рукопожатие (Handshake) --- */
  FPC_STATE_TLS_INIT_CMD,       /* Инициализация OpenSSL и отправка CMD_TLS_INIT */
  FPC_STATE_TLS_DO_HANDSHAKE,   /* Шаг SSL_do_handshake */
  FPC_STATE_TLS_SEND_CHUNKS,    /* Отправка исходящих записей из wbio по 56 байт */
  FPC_STATE_TLS_RECV_DATA,      /* Чтение входящих записей EVT_TLS в rbio */

  /* --- Захват изображения --- */
  FPC_STATE_CAPTURE_ARM,        /* CMD_ARM: перевод сенсора в ожидание пальца */
  FPC_STATE_CAPTURE_WAIT_FINGER,/* Ожидание EVT_FINGER_DWN (с обработкой TLS keepalive) */
  FPC_STATE_CAPTURE_WAIT_FINGER_UP, /* Ожидание EVT_FINGER_UP перед следующим этапом записи */
  FPC_STATE_CAPTURE_GET_IMAGE,  /* CMD_GET_IMG: запрос кадра */
  FPC_STATE_CAPTURE_RECV_IMAGE, /* Прием и расшифровка EVT_IMG через TLS */
  FPC_STATE_CAPTURE_CLEAR_IMAGE,/* CMD_CLR_IMG: очистка буфера сенсора */
  FPC_STATE_CAPTURE_PROCESS,    /* Проверка заголовка, поворот и матчинг */

  /* --- Отмена операции --- */
  FPC_STATE_ABORTING,           /* Отправка CMD_ABORT перед завершением отмены */
} FpcState;

/* --- Текущая операция libfprint --- */
typedef enum {
  FPC_OP_NONE = 0,
  FPC_OP_OPEN,
  FPC_OP_ENROLL,
  FPC_OP_VERIFY,
  FPC_OP_IDENTIFY,
  FPC_OP_CAPTURE,
} FpcOperation;

/* Результат разбора входящего Bulk-пакета */
typedef enum {
  FPC_BULK_TLS_OK = 0,   /* Пакет EVT_TLS успешно записан в rbio */
  FPC_BULK_SKIP_EVENT,   /* Не-TLS событие (например, FINGER_DWN/UP) — пропустить */
  FPC_BULK_INVALID,      /* Поврежденный пакет */
} FpcBulkResult;

static const gchar *
fpc_state_to_string(FpcState state)
{
  switch (state) {
    case FPC_STATE_NONE:                return "NONE";
    case FPC_STATE_INIT_SEND_SESSION:   return "INIT_SEND_SESSION";
    case FPC_STATE_INIT_RECV_SESSION:   return "INIT_RECV_SESSION";
    case FPC_STATE_INIT_INDICATE_S0:    return "INIT_INDICATE_S0";
    case FPC_STATE_INIT_CLEAR_IMAGE:    return "INIT_CLEAR_IMAGE";
    case FPC_STATE_INIT_SET_TLS_KEY:    return "INIT_SET_TLS_KEY";
    case FPC_STATE_TLS_INIT_CMD:        return "TLS_INIT_CMD";
    case FPC_STATE_TLS_DO_HANDSHAKE:    return "TLS_DO_HANDSHAKE";
    case FPC_STATE_TLS_SEND_CHUNKS:     return "TLS_SEND_CHUNKS";
    case FPC_STATE_TLS_RECV_DATA:       return "TLS_RECV_DATA";
    case FPC_STATE_CAPTURE_ARM:         return "CAPTURE_ARM";
    case FPC_STATE_CAPTURE_WAIT_FINGER: return "CAPTURE_WAIT_FINGER";
    case FPC_STATE_CAPTURE_WAIT_FINGER_UP: return "CAPTURE_WAIT_FINGER_UP";
    case FPC_STATE_CAPTURE_GET_IMAGE:   return "CAPTURE_GET_IMAGE";
    case FPC_STATE_CAPTURE_RECV_IMAGE:  return "CAPTURE_RECV_IMAGE";
    case FPC_STATE_CAPTURE_CLEAR_IMAGE: return "CAPTURE_CLEAR_IMAGE";
    case FPC_STATE_CAPTURE_PROCESS:     return "CAPTURE_PROCESS";
    case FPC_STATE_ABORTING:            return "ABORTING";
    default:                            return "UNKNOWN";
  }
}

static const gchar *
fpc_op_to_string(FpcOperation op)
{
  switch (op) {
    case FPC_OP_NONE:     return "NONE";
    case FPC_OP_OPEN:     return "OPEN";
    case FPC_OP_ENROLL:   return "ENROLL";
    case FPC_OP_VERIFY:   return "VERIFY";
    case FPC_OP_IDENTIFY: return "IDENTIFY";
    case FPC_OP_CAPTURE:  return "CAPTURE";
    default:              return "UNKNOWN";
  }
}

/* ============== Структура устройства ============== */
#define FPI_TYPE_DEVICE_FPC_A921 (fpi_device_fpc_a921_get_type())
G_DECLARE_FINAL_TYPE(FpiDeviceFpcA921, fpi_device_fpc_a921, FPI,
                     DEVICE_FPC_A921, FpDevice)

struct _FpiDeviceFpcA921
{
  FpDevice parent;

  /* --- Машина состояний --- */
  FpcState     state;
  FpcOperation current_op;
  gboolean     cancelling;
  gboolean     suspending;
  gboolean     finger_on_sensor;

  /* --- Сессия и ключи --- */
  guint8 session_id[4];
  guint8 psk[TLS_PSK_SIZE];

  /* --- Информация из EVT_INIT_RESULT --- */
  guint16 sensor_type;
  guint16 hw_id;
  guint16 raw_width;
  guint16 raw_height;
  guint16 fw_caps;
  gchar   firmware[17];

  /* --- OpenSSL TLS --- */
  SSL_CTX *ssl_ctx;
  SSL     *ssl;
  BIO     *rbio;
  BIO     *wbio;
  gboolean tls_ready;
  gint     handshake_iterations;

  /* --- Сборка фрагментированных Bulk-событий EVT_TLS --- */
  guint32  tls_evt_remaining;

  /* --- Буфер отправки TLS (Host -> Device) --- */
  guint8  *tls_send_buf;
  gsize    tls_send_len;
  gsize    tls_send_offset;

  /* --- Буфер изображения (расшифрованный EVT_IMG) --- */
  guint8   image_buffer[MAX_IMAGE_BUF_SIZE];
  gsize    image_buffer_len;
  gint     image_packet_count;

  /* Временный буфер для вычитывания из SSL_read */
  guint8   tls_read_buf[USB_BULK_BUF_SIZE];

  /* --- Данные для многоэтапной записи (Enroll) --- */
  GPtrArray *enroll_samples;
  gint       enroll_stage;
  guint8     last_sample[IMAGE_WIDTH * IMAGE_HEIGHT];
  gboolean   has_last_sample;

  /* --- Пороги сравнения --- */
  gint       score_threshold;
};

G_DEFINE_TYPE(FpiDeviceFpcA921, fpi_device_fpc_a921, FP_TYPE_DEVICE)

/* ============== Прототипы функций ============== */
static void fpc_ssm_next_state(FpiDeviceFpcA921 *self);
static void fpc_ssm_run_state(FpiDeviceFpcA921 *self);
static void fpc_complete_with_error(FpiDeviceFpcA921 *self, GError *error);
static void fpc_abort_and_cancel(FpiDeviceFpcA921 *self);
static void fpc_tls_cleanup(FpiDeviceFpcA921 *self);
static gboolean fpc_tls_init(FpiDeviceFpcA921 *self, GError **error);
static void fpc_process_captured_image(FpiDeviceFpcA921 *self);
static void fpc_suspend_sleep_cb(FpiUsbTransfer *transfer, FpDevice *device,
                                 gpointer user_data, GError *error);
static void fpc_dev_cancel(FpDevice *device);

/* ============== Макросы логирования ============== */
#define fpc_dbg(_self, fmt, ...) \
  fp_dbg("[%s:%s] " fmt, \
         fpc_state_to_string((_self)->state), \
         fpc_op_to_string((_self)->current_op), \
         ##__VA_ARGS__)

#define fpc_info(_self, fmt, ...) \
  fp_info("[%s:%s] " fmt, \
          fpc_state_to_string((_self)->state), \
          fpc_op_to_string((_self)->current_op), \
          ##__VA_ARGS__)

#define fpc_warn(_self, fmt, ...) \
  fp_warn("[%s:%s] " fmt, \
          fpc_state_to_string((_self)->state), \
          fpc_op_to_string((_self)->current_op), \
          ##__VA_ARGS__)

#define fpc_err(_self, fmt, ...) \
  fp_err("[%s:%s] " fmt, \
         fpc_state_to_string((_self)->state), \
         fpc_op_to_string((_self)->current_op), \
         ##__VA_ARGS__)

/* ============== Вспомогательные функции ============== */

static void
fpc_log_hex(FpiDeviceFpcA921 *self, const gchar *prefix,
            const guint8 *data, gsize len)
{
  g_autoptr(GString) hex = g_string_new(NULL);
  gsize max_len = MIN(len, 32);

  for (gsize i = 0; i < max_len; i++)
    g_string_append_printf(hex, "%02X ", data[i]);
  if (len > max_len)
    g_string_append_printf(hex, "... (+%zu)", len - max_len);

  fpc_dbg(self, "%s[%zu]: %s", prefix, len, hex->str);
}

static void
fpc_set_state(FpiDeviceFpcA921 *self, FpcState new_state)
{
  if (self->state != new_state)
  {
    fp_dbg("State: %s -> %s",
           fpc_state_to_string(self->state),
           fpc_state_to_string(new_state));
    self->state = new_state;
  }
}

static void
fpc_handle_finger_event(FpiDeviceFpcA921 *self, guint32 event_id)
{
  gboolean report = self->current_op != FPC_OP_NONE &&
                    self->current_op != FPC_OP_OPEN;

  if (event_id == EVT_FINGER_DWN)
  {
    self->finger_on_sensor = TRUE;
    if (report)
      fpi_device_report_finger_status(FP_DEVICE(self), FP_FINGER_STATUS_PRESENT);
  }
  else if (event_id == EVT_FINGER_UP)
  {
    self->finger_on_sensor = FALSE;
    if (report)
      fpi_device_report_finger_status(FP_DEVICE(self), FP_FINGER_STATUS_NONE);
  }
}

static gboolean
fpc_is_cancelled_error(FpiDeviceFpcA921 *self, const GError *error)
{
  return self->cancelling ||
         (error != NULL &&
          g_error_matches(error, G_IO_ERROR, G_IO_ERROR_CANCELLED));
}

/* Поворот изображения на 90° против часовой стрелки: (64x176) -> (176x64) */
static void
fpc_rotate_90_ccw(const guint8 *src, guint8 *dst,
                  int raw_width, int raw_height)
{
  for (int y = 0; y < raw_height; y++)
  {
    int base = y * raw_width;
    for (int x = 0; x < raw_width; x++)
    {
      dst[(raw_width - 1 - x) * raw_height + y] = src[base + x];
    }
  }
}

static gboolean
fpc_check_image_quality(const guint8 *data, gint width, gint height)
{
  gsize len;
  guint8 min = 255, max = 0;
  guint64 sum = 0, sum_sq = 0;
  gdouble mean, variance;

  if (!data || width <= 0 || height <= 0)
    return FALSE;

  len = (gsize)width * (gsize)height;
  for (gsize i = 0; i < len; i++)
  {
    guint8 v = data[i];
    min = MIN(min, v);
    max = MAX(max, v);
    sum += v;
    sum_sq += (guint64)v * v;
  }

  mean = (gdouble)sum / (gdouble)len;
  variance = (gdouble)sum_sq / (gdouble)len - mean * mean;

  return variance >= FPC_MIN_IMAGE_VARIANCE &&
         (gint)max - (gint)min >= FPC_MIN_IMAGE_RANGE;
}

static gdouble
fpc_image_mean_diff(const guint8 *a, const guint8 *b, gsize len)
{
  guint64 diff = 0;

  for (gsize i = 0; i < len; i++)
    diff += a[i] > b[i] ? a[i] - b[i] : b[i] - a[i];

  return (gdouble)diff / (gdouble)len;
}

static void
fpc_enroll_retry(FpiDeviceFpcA921 *self, gint stage,
                 FpDeviceRetry retry, const gchar *message)
{
  fpc_warn(self, "%s", message);
  fpi_device_enroll_progress(FP_DEVICE(self), stage, NULL,
                             fpi_device_retry_new_msg(retry, "%s", message));
  fpi_device_report_finger_status(FP_DEVICE(self), FP_FINGER_STATUS_NONE);
  fpc_set_state(self, FPC_STATE_CAPTURE_WAIT_FINGER_UP);
  fpc_ssm_run_state(self);
}

/* ============== Генерация запечатанного ключа (make_tls_key_blob) ============== */
static gboolean
fpc_make_tls_key_blob(const guint8 psk[TLS_PSK_SIZE],
                      guint8 out_blob[TLS_KEY_BLOB_SIZE])
{
  static const guint8 seal_seed[]   = "FPC_SEALING_KEY"; /* 16 байт с '\0' */
  static const guint8 kdf_hmac[]    = "\x00\x00\x00\x01" "application keys\0" "\x00\x00\x02\x00";
  static const guint8 kdf_crypt[]   = "\x00\x00\x00\x02" "application keys\0" "\x00\x00\x02\x00";
  static const guint8 kdf_iv[]      = "iv\0\x20\x20\xf0\x0d";
  static const guint8 hmac_prefix[] = "FPC_HMAC_KEY";    /* 13 байт с '\0' */
  static const guint8 seal_aad[]    = "FPC_KEY_AAD";     /* 11 байт без '\0' */

  guint8 seal_key[32];
  guint8 hmac_key[32];
  guint8 crypt_key[32];
  guint8 iv_full[32];
  guint8 encrypted_key[TLS_PSK_SIZE];
  guint8 pad[TLS_KEY_PAD_SIZE];
  guint8 tag[32];
  guint8 hmac_input[sizeof(hmac_prefix) + TLS_PSK_SIZE + (sizeof(seal_aad) - 1)];
  unsigned int md_len = 0;
  int out_len = 0, final_len = 0;
  gboolean ret = FALSE;

  if (EVP_Digest(seal_seed, sizeof(seal_seed), seal_key, &md_len, EVP_sha256(), NULL) != 1)
    goto out;

  if (!HMAC(EVP_sha256(), seal_key, 32, kdf_hmac, sizeof(kdf_hmac) - 1, hmac_key, &md_len) ||
      !HMAC(EVP_sha256(), seal_key, 32, kdf_crypt, sizeof(kdf_crypt) - 1, crypt_key, &md_len) ||
      !HMAC(EVP_sha256(), hmac_key, 32, kdf_iv, sizeof(kdf_iv) - 1, iv_full, &md_len))
    goto out;

  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (!ctx)
    goto out;

  gboolean enc_ok =
    (EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, crypt_key, iv_full) == 1) &&
    (EVP_CIPHER_CTX_set_padding(ctx, 0) == 1) &&
    (EVP_EncryptUpdate(ctx, encrypted_key, &out_len, psk, TLS_PSK_SIZE) == 1) &&
    (EVP_EncryptFinal_ex(ctx, encrypted_key + out_len, &final_len) == 1) &&
    (out_len + final_len == TLS_PSK_SIZE);

  EVP_CIPHER_CTX_free(ctx);
  if (!enc_ok)
    goto out;

  if (RAND_bytes(pad, sizeof(pad)) != 1)
    goto out;

  memcpy(hmac_input, hmac_prefix, sizeof(hmac_prefix));
  memcpy(hmac_input + sizeof(hmac_prefix), encrypted_key, TLS_PSK_SIZE);
  memcpy(hmac_input + sizeof(hmac_prefix) + TLS_PSK_SIZE, seal_aad, sizeof(seal_aad) - 1);

  if (!HMAC(EVP_sha256(), hmac_key, 32, hmac_input, sizeof(hmac_input), tag, &md_len))
    goto out;

  guint32 header[7] = {
    GUINT32_TO_LE(SEAL_MAGIC),
    GUINT32_TO_LE(28),
    GUINT32_TO_LE(32),
    GUINT32_TO_LE(76),
    GUINT32_TO_LE(11),
    GUINT32_TO_LE(87),
    GUINT32_TO_LE(32)
  };

  memcpy(out_blob, header, 28);
  memcpy(out_blob + 28, encrypted_key, 32);
  memcpy(out_blob + 60, pad, 16);
  memcpy(out_blob + 76, seal_aad, 11);
  memcpy(out_blob + 87, tag, 32);

  ret = TRUE;

out:
  OPENSSL_cleanse(seal_key, sizeof(seal_key));
  OPENSSL_cleanse(hmac_key, sizeof(hmac_key));
  OPENSSL_cleanse(crypt_key, sizeof(crypt_key));
  OPENSSL_cleanse(iv_full, sizeof(iv_full));
  OPENSSL_cleanse(hmac_input, sizeof(hmac_input));
  return ret;
}

/* ============== Обработка ошибок и отмены ============== */

static void
fpc_operation_done(FpiDeviceFpcA921 *self)
{
  if (self->current_op != FPC_OP_NONE && self->current_op != FPC_OP_OPEN)
    fpi_device_report_finger_status(FP_DEVICE(self), FP_FINGER_STATUS_NONE);
  self->current_op = FPC_OP_NONE;
  fpc_set_state(self, FPC_STATE_NONE);
}

static void
fpc_complete_with_error(FpiDeviceFpcA921 *self, GError *error)
{
  FpDevice *device = FP_DEVICE(self);
  FpcOperation op = self->current_op;

  if (!error)
  {
    fpc_err(self, "complete_with_error called with NULL error");
    error = g_error_new(FP_DEVICE_ERROR, FP_DEVICE_ERROR_GENERAL,
                        "Unknown error");
  }

  if (g_error_matches(error, G_IO_ERROR, G_IO_ERROR_CANCELLED))
    fpc_dbg(self, "Operation %s cancelled", fpc_op_to_string(op));
  else
    fpc_err(self, "Operation %s failed: %s", fpc_op_to_string(op), error->message);

  g_clear_pointer(&self->tls_send_buf, g_free);
  self->tls_send_len = 0;
  self->tls_send_offset = 0;
  self->tls_evt_remaining = 0;

  self->cancelling = FALSE;
  fpc_operation_done(self);

  switch (op)
  {
    case FPC_OP_OPEN:
      fpi_device_open_complete(device, error);
      break;
    case FPC_OP_ENROLL:
      fpi_device_enroll_complete(device, NULL, error);
      break;
    case FPC_OP_VERIFY:
      fpi_device_verify_complete(device, error);
      break;
    case FPC_OP_IDENTIFY:
      fpi_device_identify_complete(device, error);
      break;
    case FPC_OP_CAPTURE:
      fpi_device_capture_complete(device, NULL, error);
      break;
    default:
      g_error_free(error);
      break;
  }
}

/* ============== OpenSSL PSK Callback & TLS ============== */

static unsigned int
psk_client_cb(SSL *ssl, const char *hint,
              char *identity, unsigned int max_identity_len,
              unsigned char *psk, unsigned int max_psk_len)
{
  FpiDeviceFpcA921 *self = SSL_get_app_data(ssl);
  (void)hint;

  if (!self ||
      max_identity_len < sizeof(PSK_IDENTITY) ||
      max_psk_len < TLS_PSK_SIZE)
  {
    fp_err("PSK callback failed: invalid context or buffer too small");
    return 0;
  }

  memcpy(identity, PSK_IDENTITY, sizeof(PSK_IDENTITY));
  memcpy(psk, self->psk, TLS_PSK_SIZE);
  return TLS_PSK_SIZE;
}

static gboolean
fpc_tls_init(FpiDeviceFpcA921 *self, GError **error)
{
  fpc_tls_cleanup(self);
  fpc_dbg(self, "Initializing OpenSSL TLS 1.2 PSK client");

  self->ssl_ctx = SSL_CTX_new(TLS_client_method());
  if (self->ssl_ctx == NULL)
  {
    g_set_error(error, G_IO_ERROR, G_IO_ERROR_FAILED, "SSL_CTX_new failed");
    return FALSE;
  }

  SSL_CTX_set_min_proto_version(self->ssl_ctx, TLS1_2_VERSION);
  SSL_CTX_set_max_proto_version(self->ssl_ctx, TLS1_2_VERSION);
  SSL_CTX_set_verify(self->ssl_ctx, SSL_VERIFY_NONE, NULL);

  if (SSL_CTX_set_cipher_list(self->ssl_ctx, TLS_CIPHER_LIST) != 1)
  {
    g_set_error(error, G_IO_ERROR, G_IO_ERROR_FAILED,
                "Failed to set TLS PSK cipher list");
    fpc_tls_cleanup(self);
    return FALSE;
  }

  SSL_CTX_set_psk_client_callback(self->ssl_ctx, psk_client_cb);

  self->ssl = SSL_new(self->ssl_ctx);
  if (self->ssl == NULL)
  {
    g_set_error(error, G_IO_ERROR, G_IO_ERROR_FAILED, "SSL_new failed");
    fpc_tls_cleanup(self);
    return FALSE;
  }

  SSL_set_app_data(self->ssl, self);

  self->rbio = BIO_new(BIO_s_mem());
  self->wbio = BIO_new(BIO_s_mem());
  if (self->rbio == NULL || self->wbio == NULL)
  {
    g_set_error(error, G_IO_ERROR, G_IO_ERROR_FAILED, "BIO_new failed");
    if (self->rbio) BIO_free(self->rbio);
    if (self->wbio) BIO_free(self->wbio);
    self->rbio = NULL;
    self->wbio = NULL;
    fpc_tls_cleanup(self);
    return FALSE;
  }

  SSL_set_bio(self->ssl, self->rbio, self->wbio);
  SSL_set_connect_state(self->ssl);

  self->tls_ready = FALSE;
  self->handshake_iterations = 0;
  self->tls_evt_remaining = 0;

  return TRUE;
}

static void
fpc_tls_cleanup(FpiDeviceFpcA921 *self)
{
  if (!self)
    return;

  if (self->ssl != NULL)
  {
    SSL_free(self->ssl);
    self->ssl = NULL;
    self->rbio = NULL;
    self->wbio = NULL;
  }
  if (self->ssl_ctx != NULL)
  {
    SSL_CTX_free(self->ssl_ctx);
    self->ssl_ctx = NULL;
  }

  self->tls_ready = FALSE;
  self->handshake_iterations = 0;
  self->tls_evt_remaining = 0;

  g_clear_pointer(&self->tls_send_buf, g_free);
  self->tls_send_len = 0;
  self->tls_send_offset = 0;
}

/*
 * Разбирает 12-байтный заголовок Bulk-события (<III: event_id, total_len, status).
 * Если пришло не-TLS событие (например, запоздалый EVT_FINGER_DWN/UP),
 * возвращает FPC_BULK_SKIP_EVENT, чтобы вызывающий код просто прочитал следующий пакет.
 */
static FpcBulkResult
fpc_feed_tls_bulk_packet(FpiDeviceFpcA921 *self, const guint8 *data, gsize len)
{
  if (self->tls_evt_remaining > 0)
  {
    gsize chunk = MIN(len, (gsize)self->tls_evt_remaining);
    BIO_write(self->rbio, data, (int)chunk);
    self->tls_evt_remaining -= (guint32)chunk;
    return FPC_BULK_TLS_OK;
  }

  if (len < FPC_HEADER_SIZE)
  {
    fpc_warn(self, "Short bulk packet: %zu bytes", len);
    return FPC_BULK_INVALID;
  }

  guint32 event_id, total_len, status;
  memcpy(&event_id, data, 4);
  memcpy(&total_len, data + 4, 4);
  memcpy(&status, data + 8, 4);
  event_id  = GUINT32_FROM_LE(event_id);
  total_len = GUINT32_FROM_LE(total_len);
  status    = GUINT32_FROM_LE(status);

  if (event_id != EVT_TLS)
  {
    fpc_dbg(self, "Skipping non-TLS bulk event 0x%x (total_len=%u, status=%u)",
            event_id, total_len, status);
    fpc_handle_finger_event(self, event_id);
    return FPC_BULK_SKIP_EVENT;
  }

  if (total_len < FPC_HEADER_SIZE)
  {
    fpc_warn(self, "Invalid EVT_TLS total_len=%u", total_len);
    return FPC_BULK_INVALID;
  }

  gsize payload_total = total_len - FPC_HEADER_SIZE;
  gsize payload_now   = MIN(len - FPC_HEADER_SIZE, payload_total);

  if (payload_now > 0)
    BIO_write(self->rbio, data + FPC_HEADER_SIZE, (int)payload_now);

  self->tls_evt_remaining = (guint32)(payload_total - payload_now);
  return FPC_BULK_TLS_OK;
}

static gboolean
fpc_drain_tls_input(FpiDeviceFpcA921 *self)
{
  int n;
  while ((n = SSL_read(self->ssl, self->tls_read_buf,
                       sizeof(self->tls_read_buf))) > 0)
  {
    /* Отбрасываем расшифрованный TLS keepalive */
  }

  int ssl_err = SSL_get_error(self->ssl, n);
  if (ssl_err != SSL_ERROR_WANT_READ && ssl_err != SSL_ERROR_WANT_WRITE)
  {
    fpc_warn(self, "SSL error while draining input: %d", ssl_err);
    fpc_tls_cleanup(self);
    fpc_complete_with_error(self,
                            g_error_new(FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                                        "SSL error: %d", ssl_err));
    return FALSE;
  }

  if (BIO_ctrl_pending(self->wbio) > 0)
    fpc_warn(self, "Unexpected TLS output pending while waiting for finger");

  return TRUE;
}

/* ============== USB Операции ============== */

static void
fpc_send_ctrl_cmd(FpiDeviceFpcA921 *self, guint8 request,
                  guint16 value, guint16 index,
                  const guint8 *data, gsize len,
                  FpiUsbTransferCallback callback)
{
  FpiUsbTransfer *transfer;
  GCancellable *cancellable = NULL;

  fpc_dbg(self, "CTRL OUT: req=0x%02X val=0x%04X idx=0x%04X len=%zu",
          request, value, index, len);

  if (data != NULL && len > 0)
    fpc_log_hex(self, "TX", data, len);

  transfer = fpi_usb_transfer_new(FP_DEVICE(self));
  transfer->short_is_error = TRUE;

  fpi_usb_transfer_fill_control(transfer,
                                G_USB_DEVICE_DIRECTION_HOST_TO_DEVICE,
                                G_USB_DEVICE_REQUEST_TYPE_VENDOR,
                                G_USB_DEVICE_RECIPIENT_DEVICE,
                                request, value, index, len);

  if (data != NULL && len > 0)
    memcpy(transfer->buffer, data, len);

  /* Команды CMD_ABORT и CMD_INDICATE_S_STATE должны выполняться даже при отмененном cancellable */
  if (request != CMD_ABORT && request != CMD_INDICATE_S_STATE)
    cancellable = fpi_device_get_cancellable(FP_DEVICE(self));

  fpi_usb_transfer_submit(transfer, USB_TIMEOUT_MS, cancellable, callback, NULL);
}

static void
fpc_recv_bulk(FpiDeviceFpcA921 *self, gsize len, guint timeout_ms,
              FpiUsbTransferCallback callback)
{
  FpiUsbTransfer *transfer;
  GCancellable *cancellable = NULL;

  fpc_dbg(self, "BULK IN: len=%zu timeout=%u", len, timeout_ms);

  transfer = fpi_usb_transfer_new(FP_DEVICE(self));
  transfer->short_is_error = FALSE;
  fpi_usb_transfer_fill_bulk(transfer, EP_IN, len);

  cancellable = fpi_device_get_cancellable(FP_DEVICE(self));
  fpi_usb_transfer_submit(transfer, timeout_ms, cancellable, callback, NULL);
}

/* ============== Отмена и дизарм сенсора (CMD_ABORT) ============== */

static void
fpc_abort_cmd_cb(FpiUsbTransfer *transfer, FpDevice *device,
                 gpointer user_data, GError *error)
{
  FpiDeviceFpcA921 *self = FPI_DEVICE_FPC_A921(device);

  if (error != NULL)
  {
    fpc_dbg(self, "ABORT command ignored error: %s", error->message);
    g_error_free(error);
  }
  else
  {
    fpc_dbg(self, "ABORT command completed (sensor disarmed)");
  }

  fpc_complete_with_error(self,
                          g_error_new(G_IO_ERROR, G_IO_ERROR_CANCELLED,
                                      "Operation was cancelled"));

  if (self->suspending)
  {
    fpc_send_ctrl_cmd(self, CMD_INDICATE_S_STATE, S_STATE_SX_SLEEP, 0,
                      NULL, 0, fpc_suspend_sleep_cb);
  }
}

/*
 * Переводит драйвер в состояние FPC_STATE_ABORTING и отправляет CMD_ABORT,
 * сохраняя активную TLS-сессию (если она уже была установлена).
 */
static void
fpc_abort_and_cancel(FpiDeviceFpcA921 *self)
{
  if (self->state == FPC_STATE_ABORTING)
    return;

  /* Если отмена произошла посреди незаконченного TLS handshake — сбрасываем TLS */
  if (!self->tls_ready)
    fpc_tls_cleanup(self);

  fpc_set_state(self, FPC_STATE_ABORTING);
  fpc_send_ctrl_cmd(self, CMD_ABORT, 0x0001, 0, NULL, 0, fpc_abort_cmd_cb);
}

/* ============== USB Callbacks ============== */

static void
fpc_ctrl_cmd_cb(FpiUsbTransfer *transfer, FpDevice *device,
                gpointer user_data, GError *error)
{
  FpiDeviceFpcA921 *self = FPI_DEVICE_FPC_A921(device);

  if (fpc_is_cancelled_error(self, error))
  {
    g_clear_error(&error);
    fpc_abort_and_cancel(self);
    return;
  }

  if (error != NULL)
  {
    fpc_complete_with_error(self, error);
    return;
  }

  fpc_ssm_next_state(self);
}

/* Колбэк ожидания 100 мс после отправки CMD_SET_TLS_KEY */
static void
fpc_tls_key_settle_cb(FpDevice *device, gpointer user_data)
{
  FpiDeviceFpcA921 *self = FPI_DEVICE_FPC_A921(device);
  GCancellable *cancellable = fpi_device_get_cancellable(device);

  if (self->cancelling ||
      (cancellable && g_cancellable_is_cancelled(cancellable)))
  {
    fpc_abort_and_cancel(self);
    return;
  }

  fpc_ssm_next_state(self);
}

static void
fpc_set_tls_key_cb(FpiUsbTransfer *transfer, FpDevice *device,
                   gpointer user_data, GError *error)
{
  FpiDeviceFpcA921 *self = FPI_DEVICE_FPC_A921(device);

  if (fpc_is_cancelled_error(self, error))
  {
    g_clear_error(&error);
    fpc_abort_and_cancel(self);
    return;
  }

  if (error != NULL)
  {
    fpc_complete_with_error(self, error);
    return;
  }

  fpi_device_add_timeout(device, TLS_KEY_SETTLE_MS,
                         fpc_tls_key_settle_cb, NULL, NULL);
}

/* Разбор ответа EVT_INIT_RESULT (38 байт) после CMD_INIT */
static void
fpc_init_session_cb(FpiUsbTransfer *transfer, FpDevice *device,
                    gpointer user_data, GError *error)
{
  FpiDeviceFpcA921 *self = FPI_DEVICE_FPC_A921(device);

  if (fpc_is_cancelled_error(self, error))
  {
    g_clear_error(&error);
    fpc_abort_and_cancel(self);
    return;
  }

  if (error != NULL)
  {
    fpc_complete_with_error(self, error);
    return;
  }

  if (transfer->actual_length >= FPC_HEADER_SIZE)
  {
    const guint8 *data = transfer->buffer;
    guint32 event_id, total_len, status;
    memcpy(&event_id, data, 4);
    memcpy(&total_len, data + 4, 4);
    memcpy(&status, data + 8, 4);
    event_id  = GUINT32_FROM_LE(event_id);
    total_len = GUINT32_FROM_LE(total_len);
    status    = GUINT32_FROM_LE(status);

    /* Пропускаем старые события из очереди (например, FINGER_DWN/UP от прошлой сессии) */
    if (event_id != EVT_INIT_RESULT)
    {
      fpc_dbg(self, "Skipping stale event 0x%x (len=%u) while waiting for INIT_RESULT",
              event_id, total_len);
      fpc_ssm_run_state(self);
      return;
    }

    if (status != 0 || transfer->actual_length < 38)
    {
      fpc_complete_with_error(self,
                              g_error_new(FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                                          "Bad INIT_RESULT: status=%u len=%zd",
                                          status, transfer->actual_length));
      return;
    }

    guint16 sensor, hw_id, rw, rh, fw_caps;
    memcpy(&sensor, data + 12, 2);
    memcpy(&hw_id, data + 14, 2);
    memcpy(&rw, data + 16, 2);
    memcpy(&rh, data + 18, 2);
    memcpy(&fw_caps, data + 36, 2);

    self->sensor_type = GUINT16_FROM_LE(sensor);
    self->hw_id       = GUINT16_FROM_LE(hw_id);
    self->raw_width   = GUINT16_FROM_LE(rw);
    self->raw_height  = GUINT16_FROM_LE(rh);
    self->fw_caps     = GUINT16_FROM_LE(fw_caps);

    memcpy(self->firmware, data + 20, 16);
    self->firmware[16] = '\0';

    fpc_info(self, "Sensor: 0x%04X, HW: 0x%04X, FW: '%s', Caps: 0x%04X, Raw: %ux%u",
             self->sensor_type, self->hw_id, self->firmware,
             self->fw_caps, self->raw_width, self->raw_height);

    if (self->raw_width != IMAGE_RAW_WIDTH || self->raw_height != IMAGE_RAW_HEIGHT)
    {
      fpc_complete_with_error(self,
                              g_error_new(FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                                          "Unexpected sensor dimensions: %ux%u (expected %dx%d)",
                                          self->raw_width, self->raw_height,
                                          IMAGE_RAW_WIDTH, IMAGE_RAW_HEIGHT));
      return;
    }

    fpc_ssm_next_state(self);
    return;
  }

  fpc_complete_with_error(self,
                          g_error_new(FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                                      "Short packet on INIT_RESULT: %zd bytes",
                                      transfer->actual_length));
}

static void
fpc_tls_send_chunk_cb(FpiUsbTransfer *transfer, FpDevice *device,
                      gpointer user_data, GError *error)
{
  FpiDeviceFpcA921 *self = FPI_DEVICE_FPC_A921(device);

  if (fpc_is_cancelled_error(self, error))
  {
    g_clear_error(&error);
    fpc_abort_and_cancel(self);
    return;
  }

  if (error != NULL)
  {
    fpc_complete_with_error(self, error);
    return;
  }

  if (self->tls_send_offset < self->tls_send_len)
  {
    fpc_ssm_run_state(self);
    return;
  }

  g_clear_pointer(&self->tls_send_buf, g_free);
  self->tls_send_len = 0;
  self->tls_send_offset = 0;

  if (self->tls_ready)
  {
    if (self->current_op == FPC_OP_OPEN)
    {
      self->current_op = FPC_OP_NONE;
      fpc_set_state(self, FPC_STATE_NONE);
      fpi_device_open_complete(FP_DEVICE(self), NULL);
    }
    else
    {
      fpc_set_state(self, FPC_STATE_CAPTURE_ARM);
      fpc_ssm_run_state(self);
    }
    return;
  }

  fpc_set_state(self, FPC_STATE_TLS_RECV_DATA);
  fpc_ssm_run_state(self);
}

static void
fpc_tls_recv_cb(FpiUsbTransfer *transfer, FpDevice *device,
                gpointer user_data, GError *error)
{
  FpiDeviceFpcA921 *self = FPI_DEVICE_FPC_A921(device);

  if (fpc_is_cancelled_error(self, error))
  {
    g_clear_error(&error);
    fpc_abort_and_cancel(self);
    return;
  }

  if (error != NULL)
  {
    if (g_error_matches(error, G_USB_DEVICE_ERROR,
                        G_USB_DEVICE_ERROR_TIMED_OUT))
    {
      g_error_free(error);
      fpc_set_state(self, FPC_STATE_TLS_DO_HANDSHAKE);
      fpc_ssm_run_state(self);
      return;
    }
    fpc_complete_with_error(self, error);
    return;
  }

  if (transfer->actual_length > 0)
  {
    FpcBulkResult res = fpc_feed_tls_bulk_packet(self, transfer->buffer,
                                                 (gsize)transfer->actual_length);
    if (res == FPC_BULK_SKIP_EVENT)
    {
      /* Пропускаем постороннее событие (например, FINGER_DWN) и читаем дальше */
      fpc_ssm_run_state(self);
      return;
    }
    if (res == FPC_BULK_INVALID)
    {
      fpc_complete_with_error(self,
                              g_error_new(FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                                          "Invalid TLS bulk packet during handshake"));
      return;
    }

    if (self->tls_evt_remaining > 0)
    {
      fpc_ssm_run_state(self);
      return;
    }
  }

  fpc_set_state(self, FPC_STATE_TLS_DO_HANDSHAKE);
  fpc_ssm_run_state(self);
}

/* Ожидание пальца (с расшифровкой TLS keepalive и чистой отменой через CMD_ABORT) */
static void
fpc_wait_finger_cb(FpiUsbTransfer *transfer, FpDevice *device,
                   gpointer user_data, GError *error)
{
  FpiDeviceFpcA921 *self = FPI_DEVICE_FPC_A921(device);

  /* Если операция отменена пользователем или fprintd — дизармим сенсор через CMD_ABORT */
  if (fpc_is_cancelled_error(self, error))
  {
    g_clear_error(&error);
    fpc_dbg(self, "Finger wait cancelled, disarming sensor with CMD_ABORT");
    fpc_abort_and_cancel(self);
    return;
  }

  if (error != NULL)
  {
    if (g_error_matches(error, G_USB_DEVICE_ERROR, G_USB_DEVICE_ERROR_TIMED_OUT))
    {
      g_error_free(error);
      fpc_ssm_run_state(self);
      return;
    }

    fpc_warn(self, "USB Error waiting for finger: %s", error->message);
    fpc_tls_cleanup(self);
    fpc_complete_with_error(self, error);
    return;
  }

  if (self->tls_evt_remaining > 0)
  {
    if (transfer->actual_length > 0)
    {
      FpcBulkResult res = fpc_feed_tls_bulk_packet(self, transfer->buffer,
                                                   (gsize)transfer->actual_length);
      if (res == FPC_BULK_TLS_OK && !fpc_drain_tls_input(self))
        return;
    }
    fpc_ssm_run_state(self);
    return;
  }

  if (transfer->actual_length >= FPC_HEADER_SIZE)
  {
    guint32 event_id;
    memcpy(&event_id, transfer->buffer, 4);
    event_id = GUINT32_FROM_LE(event_id);

    fpc_dbg(self, "Wait finger event: 0x%x (len=%zd)",
            event_id, transfer->actual_length);

    switch (event_id)
    {
      case EVT_TLS:
        if (fpc_feed_tls_bulk_packet(self, transfer->buffer,
                                     (gsize)transfer->actual_length) == FPC_BULK_TLS_OK &&
            !fpc_drain_tls_input(self))
          return;
        fpc_ssm_run_state(self);
        break;

      case EVT_FINGER_DWN:
        fpc_handle_finger_event(self, event_id);
        if (self->state == FPC_STATE_CAPTURE_WAIT_FINGER_UP)
        {
          fpc_dbg(self, "Finger still on sensor, waiting for removal");
          fpc_ssm_run_state(self);
          break;
        }
        fpc_dbg(self, "Finger detected!");
        fpc_ssm_next_state(self);
        break;

      case EVT_FINGER_UP:
        fpc_dbg(self, "Finger removed");
        fpc_handle_finger_event(self, event_id);
        if (self->state == FPC_STATE_CAPTURE_WAIT_FINGER_UP)
          fpc_ssm_next_state(self);
        else
          fpc_ssm_run_state(self);
        break;

      default:
        fpc_dbg(self, "Ignoring event 0x%x while waiting for finger", event_id);
        fpc_ssm_run_state(self);
        break;
    }
  }
  else
  {
    fpc_ssm_run_state(self);
  }
}

/* Прием зашифрованных пакетов изображения */
static void
fpc_recv_image_cb(FpiUsbTransfer *transfer, FpDevice *device,
                  gpointer user_data, GError *error)
{
  FpiDeviceFpcA921 *self = FPI_DEVICE_FPC_A921(device);

  if (fpc_is_cancelled_error(self, error))
  {
    g_clear_error(&error);
    fpc_abort_and_cancel(self);
    return;
  }

  if (error != NULL)
  {
    if (g_error_matches(error, G_USB_DEVICE_ERROR,
                        G_USB_DEVICE_ERROR_TIMED_OUT))
    {
      g_error_free(error);
      fpc_ssm_next_state(self);
      return;
    }
    fpc_complete_with_error(self, error);
    return;
  }

  self->image_packet_count++;

  if (transfer->actual_length > 0)
  {
    FpcBulkResult res = fpc_feed_tls_bulk_packet(self, transfer->buffer,
                                                 (gsize)transfer->actual_length);
    if (res == FPC_BULK_TLS_OK)
    {
      int n;
      while ((n = SSL_read(self->ssl, self->tls_read_buf,
                           sizeof(self->tls_read_buf))) > 0)
      {
        gsize space_left = sizeof(self->image_buffer) - self->image_buffer_len;
        gsize to_copy = MIN((gsize)n, space_left);
        if (to_copy > 0)
        {
          memcpy(self->image_buffer + self->image_buffer_len,
                 self->tls_read_buf, to_copy);
          self->image_buffer_len += to_copy;
        }
      }

      if (n < 0)
      {
        int ssl_err = SSL_get_error(self->ssl, n);
        if (ssl_err != SSL_ERROR_WANT_READ && ssl_err != SSL_ERROR_WANT_WRITE)
        {
          fpc_warn(self, "SSL decryption error during image read: %d", ssl_err);
          fpc_tls_cleanup(self);
          fpc_complete_with_error(self,
                                  g_error_new(FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                                              "SSL decryption error: %d", ssl_err));
          return;
        }
      }

      if (self->image_buffer_len >= EXPECTED_IMAGE_SIZE)
      {
        fpc_ssm_next_state(self);
        return;
      }
    }

    if (self->image_packet_count >= MAX_IMAGE_PACKETS)
    {
      fpc_warn(self, "Max image packets (%d) reached", MAX_IMAGE_PACKETS);
      fpc_ssm_next_state(self);
      return;
    }

    fpc_ssm_run_state(self);
  }
  else
  {
    fpc_ssm_next_state(self);
  }
}

/* ============== Машина состояний ============== */

static void
fpc_ssm_next_state(FpiDeviceFpcA921 *self)
{
  FpcState next;

  switch (self->state)
  {
    case FPC_STATE_INIT_SEND_SESSION:
      next = FPC_STATE_INIT_RECV_SESSION;
      break;
    case FPC_STATE_INIT_RECV_SESSION:
      next = FPC_STATE_INIT_INDICATE_S0;
      break;
    case FPC_STATE_INIT_INDICATE_S0:
      next = FPC_STATE_INIT_CLEAR_IMAGE;
      break;
    case FPC_STATE_INIT_CLEAR_IMAGE:
      next = FPC_STATE_INIT_SET_TLS_KEY;
      break;
    case FPC_STATE_INIT_SET_TLS_KEY:
      next = FPC_STATE_TLS_INIT_CMD;
      break;
    case FPC_STATE_TLS_INIT_CMD:
      next = FPC_STATE_TLS_DO_HANDSHAKE;
      break;
    case FPC_STATE_TLS_DO_HANDSHAKE:
      return;
    case FPC_STATE_CAPTURE_ARM:
      next = FPC_STATE_CAPTURE_WAIT_FINGER;
      break;
    case FPC_STATE_CAPTURE_WAIT_FINGER:
      next = FPC_STATE_CAPTURE_GET_IMAGE;
      break;
    case FPC_STATE_CAPTURE_WAIT_FINGER_UP:
      next = FPC_STATE_CAPTURE_ARM;
      break;
    case FPC_STATE_CAPTURE_GET_IMAGE:
      next = FPC_STATE_CAPTURE_RECV_IMAGE;
      break;
    case FPC_STATE_CAPTURE_RECV_IMAGE:
      next = FPC_STATE_CAPTURE_CLEAR_IMAGE;
      break;
    case FPC_STATE_CAPTURE_CLEAR_IMAGE:
      next = FPC_STATE_CAPTURE_PROCESS;
      break;
    case FPC_STATE_CAPTURE_PROCESS:
      next = FPC_STATE_NONE;
      break;
    default:
      next = FPC_STATE_NONE;
      break;
  }

  fpc_set_state(self, next);
  fpc_ssm_run_state(self);
}

static void
fpc_ssm_run_state(FpiDeviceFpcA921 *self)
{
  GError *error = NULL;

  fpc_dbg(self, "Running state");

  switch (self->state)
  {
    /* ===== 1. Инициализация сессии и ключей ===== */
    case FPC_STATE_INIT_SEND_SESSION:
      RAND_bytes(self->session_id, sizeof(self->session_id));
      fpc_log_hex(self, "Session ID", self->session_id, sizeof(self->session_id));
      fpc_send_ctrl_cmd(self, CMD_INIT, 0x0001, 0,
                        self->session_id, sizeof(self->session_id),
                        fpc_ctrl_cmd_cb);
      break;

    case FPC_STATE_INIT_RECV_SESSION:
      fpc_recv_bulk(self, USB_BULK_BUF_SIZE, USB_TIMEOUT_MS,
                    fpc_init_session_cb);
      break;

    case FPC_STATE_INIT_INDICATE_S0:
      fpc_send_ctrl_cmd(self, CMD_INDICATE_S_STATE, S_STATE_S0_WAKE, 0,
                        NULL, 0, fpc_ctrl_cmd_cb);
      break;

    case FPC_STATE_INIT_CLEAR_IMAGE:
      fpc_send_ctrl_cmd(self, CMD_CLR_IMG, 0x0000, 0,
                        NULL, 0, fpc_ctrl_cmd_cb);
      break;

    case FPC_STATE_INIT_SET_TLS_KEY:
      {
        guint8 key_blob[TLS_KEY_BLOB_SIZE];
        if (RAND_bytes(self->psk, TLS_PSK_SIZE) != 1 ||
            !fpc_make_tls_key_blob(self->psk, key_blob))
        {
          g_set_error(&error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_GENERAL,
                      "Failed to generate sealed TLS PSK blob");
          fpc_complete_with_error(self, error);
          return;
        }
        fpc_dbg(self, "Sending sealed session TLS key (%d bytes)", TLS_KEY_BLOB_SIZE);
        fpc_send_ctrl_cmd(self, CMD_SET_TLS_KEY, 0x0000, 0,
                          key_blob, sizeof(key_blob),
                          fpc_set_tls_key_cb);
      }
      break;

    /* ===== 2. TLS Handshake ===== */
    case FPC_STATE_TLS_INIT_CMD:
      if (!fpc_tls_init(self, &error))
      {
        fpc_complete_with_error(self, error);
        return;
      }
      fpc_send_ctrl_cmd(self, CMD_TLS_INIT, 0x0001, 0,
                        NULL, 0, fpc_ctrl_cmd_cb);
      break;

    case FPC_STATE_TLS_DO_HANDSHAKE:
      {
        int ret, ssl_err;
        self->handshake_iterations++;

        if (self->handshake_iterations > MAX_HANDSHAKE_ITERATIONS)
        {
          g_set_error(&error, G_IO_ERROR, G_IO_ERROR_TIMED_OUT,
                      "TLS handshake exceeded max iterations");
          fpc_tls_cleanup(self);
          fpc_complete_with_error(self, error);
          return;
        }

        ret = SSL_do_handshake(self->ssl);
        ssl_err = SSL_get_error(self->ssl, ret);

        if (ret == 1)
        {
          self->tls_ready = TRUE;
          fpc_info(self, "TLS established: %s", SSL_get_cipher(self->ssl));
        }

        int pending = BIO_ctrl_pending(self->wbio);
        if (pending > 0)
        {
          g_clear_pointer(&self->tls_send_buf, g_free);
          self->tls_send_buf = g_malloc((gsize)pending);
          self->tls_send_len = (gsize)BIO_read(self->wbio,
                                               self->tls_send_buf,
                                               pending);
          self->tls_send_offset = 0;
          fpc_set_state(self, FPC_STATE_TLS_SEND_CHUNKS);
          fpc_ssm_run_state(self);
          return;
        }

        if (self->tls_ready)
        {
          if (self->current_op == FPC_OP_OPEN)
          {
            self->current_op = FPC_OP_NONE;
            fpc_set_state(self, FPC_STATE_NONE);
            fpi_device_open_complete(FP_DEVICE(self), NULL);
          }
          else
          {
            fpc_set_state(self, FPC_STATE_CAPTURE_ARM);
            fpc_ssm_run_state(self);
          }
          return;
        }

        if (ssl_err == SSL_ERROR_WANT_READ)
        {
          fpc_set_state(self, FPC_STATE_TLS_RECV_DATA);
          fpc_ssm_run_state(self);
          return;
        }

        char err_buf[256];
        ERR_error_string_n(ERR_get_error(), err_buf, sizeof(err_buf));
        g_set_error(&error, G_IO_ERROR, G_IO_ERROR_FAILED,
                    "SSL handshake failed (ssl_err=%d): %s", ssl_err, err_buf);
        fpc_tls_cleanup(self);
        fpc_complete_with_error(self, error);
      }
      break;

    case FPC_STATE_TLS_SEND_CHUNKS:
      {
        gsize remaining = self->tls_send_len - self->tls_send_offset;
        gsize chunk_size = MIN(remaining, TLS_CHUNK_SIZE);

        fpc_send_ctrl_cmd(self, CMD_TLS_DATA, 0x0001, 0,
                          self->tls_send_buf + self->tls_send_offset,
                          chunk_size, fpc_tls_send_chunk_cb);
        self->tls_send_offset += chunk_size;
      }
      break;

    case FPC_STATE_TLS_RECV_DATA:
      fpc_recv_bulk(self, USB_BULK_BUF_SIZE, TLS_TIMEOUT_MS,
                    fpc_tls_recv_cb);
      break;

    /* ===== 3. Захват изображения ===== */
    case FPC_STATE_CAPTURE_ARM:
      fpc_dbg(self, "Arming sensor");
      self->tls_evt_remaining = 0;
      self->finger_on_sensor = FALSE;
      fpi_device_report_finger_status(FP_DEVICE(self), FP_FINGER_STATUS_NEEDED);
      fpc_send_ctrl_cmd(self, CMD_ARM, 0x0001, 0,
                        self->session_id, sizeof(self->session_id),
                        fpc_ctrl_cmd_cb);
      break;

    case FPC_STATE_CAPTURE_WAIT_FINGER:
      fpc_recv_bulk(self, USB_BULK_BUF_SIZE, FINGER_TIMEOUT_MS,
                    fpc_wait_finger_cb);
      break;

    case FPC_STATE_CAPTURE_WAIT_FINGER_UP:
      fpc_ssm_next_state(self);
      break;

    case FPC_STATE_CAPTURE_GET_IMAGE:
      fpc_dbg(self, "Requesting image");
      self->image_buffer_len = 0;
      self->image_packet_count = 0;
      self->tls_evt_remaining = 0;
      fpc_send_ctrl_cmd(self, CMD_GET_IMG, 0x0000, 0, NULL, 0,
                        fpc_ctrl_cmd_cb);
      break;

    case FPC_STATE_CAPTURE_RECV_IMAGE:
      fpc_recv_bulk(self, USB_BULK_BUF_SIZE, IMAGE_TIMEOUT_MS,
                    fpc_recv_image_cb);
      break;

    case FPC_STATE_CAPTURE_CLEAR_IMAGE:
      fpc_send_ctrl_cmd(self, CMD_CLR_IMG, 0x0000, 0, NULL, 0,
                        fpc_ctrl_cmd_cb);
      break;

    case FPC_STATE_CAPTURE_PROCESS:
      fpc_process_captured_image(self);
      break;

    case FPC_STATE_ABORTING:
    case FPC_STATE_NONE:
      break;
  }
}

/* ============== Обработка изображения и сопоставление ============== */

static void
fpc_start_operation(FpiDeviceFpcA921 *self, FpcOperation op)
{
  self->current_op = op;
  self->cancelling = FALSE;
  self->finger_on_sensor = FALSE;
  self->has_last_sample = FALSE;

  if (self->tls_ready)
    fpc_set_state(self, FPC_STATE_CAPTURE_ARM);
  else
    fpc_set_state(self, FPC_STATE_INIT_SEND_SESSION);

  fpc_ssm_run_state(self);
}

static gboolean
fpc_match_print(FpiDeviceFpcA921 *self, FpPrint *print,
                FpiCustomFeatures *features, gint *best_score_out)
{
  g_autoptr(GVariant) data = NULL;
  gint best_score = 0;

  g_object_get(print, "fpi-data", &data, NULL);
  if (!data)
    return FALSE;

  if (g_variant_is_of_type(data, G_VARIANT_TYPE("aay")))
  {
    GVariantIter iter;
    GVariant *child;
    g_variant_iter_init(&iter, data);
    while ((child = g_variant_iter_next_value(&iter)) != NULL)
    {
      g_autoptr(GBytes) bytes = g_variant_get_data_as_bytes(child);
      FpiCustomFeatures *enrolled = fpi_custom_features_deserialize(bytes);
      if (enrolled)
      {
        gint score = fpi_custom_match(enrolled, features);
        if (score > best_score)
          best_score = score;
        fpi_custom_features_free(enrolled);
      }
      g_variant_unref(child);
    }
  }
  else if (g_variant_is_of_type(data, G_VARIANT_TYPE_BYTESTRING))
  {
    g_autoptr(GBytes) bytes = g_variant_get_data_as_bytes(data);
    FpiCustomFeatures *enrolled = fpi_custom_features_deserialize(bytes);
    if (enrolled)
    {
      best_score = fpi_custom_match(enrolled, features);
      fpi_custom_features_free(enrolled);
    }
  }
  else
  {
    fpc_warn(self, "Unsupported fpi-data GVariant type: %s",
             g_variant_get_type_string(data));
    return FALSE;
  }

  if (best_score_out)
    *best_score_out = best_score;
  return TRUE;
}

static void
fpc_process_captured_image(FpiDeviceFpcA921 *self)
{
  FpDevice *device = FP_DEVICE(self);
  GError *error = NULL;

  fpc_dbg(self, "Processing decrypted image buffer: %zu bytes",
          self->image_buffer_len);

  if (self->image_buffer_len < EXPECTED_IMAGE_SIZE)
  {
    g_set_error(&error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_DATA_INVALID,
                "Incomplete image: %zu < %zu",
                self->image_buffer_len, (gsize)EXPECTED_IMAGE_SIZE);
    fpc_complete_with_error(self, error);
    return;
  }

  guint32 evt_id, total_len, status;
  memcpy(&evt_id, self->image_buffer, 4);
  memcpy(&total_len, self->image_buffer + 4, 4);
  memcpy(&status, self->image_buffer + 8, 4);
  evt_id    = GUINT32_FROM_LE(evt_id);
  total_len = GUINT32_FROM_LE(total_len);
  status    = GUINT32_FROM_LE(status);

  if (evt_id != EVT_IMG || status != 0)
  {
    g_set_error(&error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                "Bad image event header: id=0x%x total_len=%u status=%u",
                evt_id, total_len, status);
    fpc_complete_with_error(self, error);
    return;
  }

  g_autofree guint8 *rotated = g_malloc(IMAGE_WIDTH * IMAGE_HEIGHT);
  const guint8 *raw_pixels = self->image_buffer + IMAGE_HEADER_SIZE;
  fpc_rotate_90_ccw(raw_pixels, rotated, IMAGE_RAW_WIDTH, IMAGE_RAW_HEIGHT);

  switch (self->current_op)
  {
    case FPC_OP_CAPTURE:
      {
        FpImage *img = fp_image_new(IMAGE_WIDTH, IMAGE_HEIGHT);
        memcpy(img->data, rotated, IMAGE_WIDTH * IMAGE_HEIGHT);
        img->ppmm = SENSOR_DPI / 25.4;

        fpc_operation_done(self);
        fpi_device_capture_complete(device, img, NULL);
        return;
      }

    case FPC_OP_ENROLL:
      {
        if (!fpc_check_image_quality(rotated, IMAGE_WIDTH, IMAGE_HEIGHT))
        {
          fpc_enroll_retry(self, self->enroll_stage,
                           FP_DEVICE_RETRY_CENTER_FINGER,
                           "Low contrast image, please center and press the finger");
          return;
        }

        FpiCustomFeatures *features = fpi_custom_extract_features(
          rotated, IMAGE_WIDTH, IMAGE_HEIGHT
        );
        gsize feature_count = features ? fpi_custom_features_get_count(features) : 0;
        fpc_dbg(self, "Extracted %zu features", feature_count);

        if (feature_count < FPC_MIN_KEYPOINTS)
        {
          fpi_custom_features_free(features);
          fpc_enroll_retry(self, self->enroll_stage,
                           FP_DEVICE_RETRY_CENTER_FINGER,
                           "Not enough features, please center the finger");
          return;
        }

        if (self->has_last_sample &&
            fpc_image_mean_diff(self->last_sample, rotated,
                                IMAGE_WIDTH * IMAGE_HEIGHT) < FPC_MAX_SAMPLE_DIFF)
        {
          fpi_custom_features_free(features);
          fpc_enroll_retry(self, self->enroll_stage,
                           FP_DEVICE_RETRY_REMOVE_FINGER,
                           "Samples are too similar, please lift and replace the finger at a slightly different position");
          return;
        }

        if (self->enroll_samples->len > 0)
        {
          FpiCustomFeatures *prev = g_ptr_array_index(
            self->enroll_samples, self->enroll_samples->len - 1
          );
          gint match_score = fpi_custom_match(prev, features);
          fpc_dbg(self, "Enroll diversity score: %d (max %d)",
                  match_score, FPC_MAX_SAMPLE_MATCH_SCORE);
          if (match_score >= FPC_MAX_SAMPLE_MATCH_SCORE)
          {
            fpi_custom_features_free(features);
            fpc_enroll_retry(self, self->enroll_stage,
                             FP_DEVICE_RETRY_REMOVE_FINGER,
                             "Samples are too similar, please lift and replace the finger at a slightly different position");
            return;
          }
        }

        g_ptr_array_add(self->enroll_samples, features);
        memcpy(self->last_sample, rotated, IMAGE_WIDTH * IMAGE_HEIGHT);
        self->has_last_sample = TRUE;
        self->enroll_stage++;
        fpc_dbg(self, "Enroll stage %d/%d complete",
                self->enroll_stage, ENROLL_STAGES);

        if (self->enroll_stage >= ENROLL_STAGES)
        {
          if (self->enroll_samples->len == 0)
          {
            g_set_error(&error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_GENERAL,
                        "No valid enroll samples collected");
            fpc_complete_with_error(self, error);
            return;
          }

          GVariantBuilder builder;
          g_variant_builder_init(&builder, G_VARIANT_TYPE("aay"));
          for (guint i = 0; i < self->enroll_samples->len; i++)
          {
            FpiCustomFeatures *f = g_ptr_array_index(self->enroll_samples, i);
            g_autoptr(GBytes) sample_bytes = fpi_custom_features_serialize(f);
            GVariant *child = g_variant_new_from_bytes(
              G_VARIANT_TYPE_BYTESTRING, sample_bytes, TRUE
            );
            g_variant_builder_add_value(&builder, child);
          }

          FpPrint *print = NULL;
          fpi_device_get_enroll_data(device, &print);
          fpi_print_set_type(print, FPI_PRINT_RAW);

          GVariant *variant = g_variant_builder_end(&builder);
          g_object_set(print, "fpi-data", variant, NULL);

          g_ptr_array_set_size(self->enroll_samples, 0);
          self->has_last_sample = FALSE;
          fpc_operation_done(self);
          fpi_device_enroll_complete(device, g_object_ref(print), NULL);
        }
        else
        {
          fpi_device_enroll_progress(device, self->enroll_stage, NULL, NULL);
          fpi_device_report_finger_status(device, FP_FINGER_STATUS_NONE);
          fpc_set_state(self, FPC_STATE_CAPTURE_WAIT_FINGER_UP);
          fpc_ssm_run_state(self);
        }
      }
      break;

    case FPC_OP_VERIFY:
      {
        FpPrint *enrolled = NULL;
        gint score = 0;

        FpiCustomFeatures *features = fpi_custom_extract_features(
          rotated, IMAGE_WIDTH, IMAGE_HEIGHT
        );
        gsize feature_count = features ? fpi_custom_features_get_count(features) : 0;
        fpc_dbg(self, "Extracted %zu features", feature_count);

        if (!features || feature_count < FPC_MIN_KEYPOINTS)
        {
          fpi_custom_features_free(features);
          GError *retry_error = g_error_new(FP_DEVICE_RETRY,
                                            FP_DEVICE_RETRY_CENTER_FINGER,
                                            "Could not extract enough features");
          fpi_device_verify_report(device, FPI_MATCH_ERROR, NULL, retry_error);
          fpc_operation_done(self);
          fpi_device_verify_complete(device, NULL);
          return;
        }

        fpi_device_get_verify_data(device, &enrolled);
        if (!fpc_match_print(self, enrolled, features, &score))
        {
          fpi_custom_features_free(features);
          fpi_device_verify_report(device, FPI_MATCH_ERROR, NULL,
                                   g_error_new(FP_DEVICE_ERROR,
                                               FP_DEVICE_ERROR_DATA_INVALID,
                                               "Enrolled print has invalid data"));
          fpc_operation_done(self);
          fpi_device_verify_complete(device, NULL);
          return;
        }

        fpi_custom_features_free(features);
        fpc_dbg(self, "Verify best score: %d (threshold: %d)",
                score, self->score_threshold);

        FpiMatchResult result = (score >= self->score_threshold)
          ? FPI_MATCH_SUCCESS : FPI_MATCH_FAIL;

        fpi_device_verify_report(device, result,
                                 (result == FPI_MATCH_SUCCESS) ? enrolled : NULL,
                                 NULL);
        fpc_operation_done(self);
        fpi_device_verify_complete(device, NULL);
      }
      break;

    case FPC_OP_IDENTIFY:
      {
        GPtrArray *prints = NULL;
        FpPrint *match = NULL;
        gint best_score = 0;

        FpiCustomFeatures *features = fpi_custom_extract_features(
          rotated, IMAGE_WIDTH, IMAGE_HEIGHT
        );
        gsize feature_count = features ? fpi_custom_features_get_count(features) : 0;
        fpc_dbg(self, "Extracted %zu features", feature_count);

        if (!features || feature_count < FPC_MIN_KEYPOINTS)
        {
          fpi_custom_features_free(features);
          GError *retry_error = g_error_new(FP_DEVICE_RETRY,
                                            FP_DEVICE_RETRY_CENTER_FINGER,
                                            "Could not extract enough features");
          fpi_device_identify_report(device, NULL, NULL, retry_error);
          fpc_operation_done(self);
          fpi_device_identify_complete(device, NULL);
          return;
        }

        fpi_device_get_identify_data(device, &prints);
        if (!prints || prints->len == 0)
        {
          fpi_custom_features_free(features);
          fpi_device_identify_report(device, NULL, NULL, NULL);
          fpc_operation_done(self);
          fpi_device_identify_complete(device, NULL);
          return;
        }

        fpc_dbg(self, "Identifying against %u prints", prints->len);
        for (guint i = 0; i < prints->len; i++)
        {
          FpPrint *print = g_ptr_array_index(prints, i);
          gint score = 0;
          if (fpc_match_print(self, print, features, &score))
          {
            fpc_dbg(self, "Print %u: best score=%d", i, score);
            if (score > best_score)
            {
              best_score = score;
              match = print;
            }
          }
        }

        fpc_dbg(self, "Identify overall best score: %d (threshold: %d)",
                best_score, self->score_threshold);
        fpi_custom_features_free(features);

        if (best_score >= self->score_threshold && match)
          fpi_device_identify_report(device, match, match, NULL);
        else
          fpi_device_identify_report(device, NULL, NULL, NULL);

        fpc_operation_done(self);
        fpi_device_identify_complete(device, NULL);
      }
      break;

    default:
      fpc_warn(self, "Unexpected operation in CAPTURE_PROCESS");
      break;
  }
}

/* ============== Операции устройства (API libfprint) ============== */

static void
fpc_dev_open(FpDevice *device)
{
  FpiDeviceFpcA921 *self = FPI_DEVICE_FPC_A921(device);
  GError *error = NULL;
  GUsbDevice *usb_dev;

  fpc_dbg(self, "Opening device");
  usb_dev = fpi_device_get_usb_device(device);

  guint64 driver_data = fpi_device_get_driver_data(device);
  if (driver_data > 0)
  {
    self->score_threshold = (gint)driver_data;
    fpc_dbg(self, "Using match threshold %d (driver data)", self->score_threshold);
  }

  if (!g_usb_device_reset(usb_dev, &error))
  {
    fpc_warn(self, "USB reset failed (ignoring): %s", error->message);
    g_clear_error(&error);
  }

  if (!g_usb_device_claim_interface(usb_dev, 0, 0, &error))
  {
    fpi_device_open_complete(device, error);
    return;
  }

  self->image_buffer_len = 0;
  if (!self->enroll_samples)
  {
    self->enroll_samples = g_ptr_array_new_with_free_func(
      (GDestroyNotify)fpi_custom_features_free
    );
  }

  fpc_start_operation(self, FPC_OP_OPEN);
}

static void
fpc_close_sleep_cb(FpiUsbTransfer *transfer, FpDevice *device,
                   gpointer user_data, GError *error)
{
  FpiDeviceFpcA921 *self = FPI_DEVICE_FPC_A921(device);
  GError *rel_error = NULL;
  GUsbDevice *usb_dev;

  if (error)
    g_error_free(error);

  fpc_tls_cleanup(self);
  self->image_buffer_len = 0;

  if (self->enroll_samples)
  {
    g_ptr_array_free(self->enroll_samples, TRUE);
    self->enroll_samples = NULL;
  }

  usb_dev = fpi_device_get_usb_device(device);
  g_usb_device_release_interface(usb_dev, 0, 0, &rel_error);
  fpi_device_close_complete(device, rel_error);
}

static void
fpc_close_abort_cb(FpiUsbTransfer *transfer, FpDevice *device,
                   gpointer user_data, GError *error)
{
  FpiDeviceFpcA921 *self = FPI_DEVICE_FPC_A921(device);

  if (error)
    g_error_free(error);

  fpc_send_ctrl_cmd(self, CMD_INDICATE_S_STATE, S_STATE_SX_SLEEP, 0,
                    NULL, 0, fpc_close_sleep_cb);
}

static void
fpc_dev_close(FpDevice *device)
{
  FpiDeviceFpcA921 *self = FPI_DEVICE_FPC_A921(device);

  fpc_dbg(self, "Closing device (sending ABORT + SX sleep)");
  fpc_send_ctrl_cmd(self, CMD_ABORT, 0x0001, 0,
                    NULL, 0, fpc_close_abort_cb);
}

static void
fpc_dev_enroll(FpDevice *device)
{
  FpiDeviceFpcA921 *self = FPI_DEVICE_FPC_A921(device);

  fpc_dbg(self, "Starting enroll");
  g_ptr_array_set_size(self->enroll_samples, 0);
  self->enroll_stage = 0;

  fpc_start_operation(self, FPC_OP_ENROLL);
}

static void
fpc_dev_verify(FpDevice *device)
{
  FpiDeviceFpcA921 *self = FPI_DEVICE_FPC_A921(device);

  fpc_dbg(self, "Starting verify");
  fpc_start_operation(self, FPC_OP_VERIFY);
}

static void
fpc_dev_identify(FpDevice *device)
{
  FpiDeviceFpcA921 *self = FPI_DEVICE_FPC_A921(device);

  fpc_dbg(self, "Starting identify");
  fpc_start_operation(self, FPC_OP_IDENTIFY);
}

static void
fpc_dev_capture(FpDevice *device)
{
  FpiDeviceFpcA921 *self = FPI_DEVICE_FPC_A921(device);

  fpc_dbg(self, "Starting capture");
  fpc_start_operation(self, FPC_OP_CAPTURE);
}

static void
fpc_suspend_sleep_cb(FpiUsbTransfer *transfer, FpDevice *device,
                     gpointer user_data, GError *error)
{
  FpiDeviceFpcA921 *self = FPI_DEVICE_FPC_A921(device);
  GError *suspend_error = NULL;

  if (error)
    g_error_free(error);

  if (self->suspending)
  {
    self->suspending = FALSE;
    suspend_error = g_error_new(FP_DEVICE_ERROR, FP_DEVICE_ERROR_BUSY,
                                "Suspended during active operation");
  }

  self->cancelling = FALSE;
  fpc_tls_cleanup(self);
  fpi_device_suspend_complete(device, suspend_error);
}

static void
fpc_dev_suspend(FpDevice *device)
{
  FpiDeviceFpcA921 *self = FPI_DEVICE_FPC_A921(device);

  fpc_dbg(self, "Suspending device");

  if (self->state != FPC_STATE_NONE)
  {
    self->suspending = TRUE;
    fpc_dev_cancel(device);
    return;
  }

  fpc_send_ctrl_cmd(self, CMD_INDICATE_S_STATE, S_STATE_SX_SLEEP, 0,
                    NULL, 0, fpc_suspend_sleep_cb);
}

static void
fpc_dev_resume(FpDevice *device)
{
  FpiDeviceFpcA921 *self = FPI_DEVICE_FPC_A921(device);

  fpc_dbg(self, "Resuming device");
  fpc_tls_cleanup(self);
  fpi_device_resume_complete(device, NULL);
}

static void
fpc_dev_cancel(FpDevice *device)
{
  FpiDeviceFpcA921 *self = FPI_DEVICE_FPC_A921(device);
  GCancellable *cancellable;

  fpc_dbg(self, "Cancel requested (state=%s)",
          fpc_state_to_string(self->state));

  if (self->state == FPC_STATE_NONE || self->state == FPC_STATE_ABORTING)
    return;

  self->cancelling = TRUE;

  /*
   * Отменяем GCancellable, если он еще не отменен. Активный USB-колбэк
   * перехватит G_IO_ERROR_CANCELLED и вызовет fpc_abort_and_cancel().
   */
  cancellable = fpi_device_get_cancellable(device);
  if (cancellable && !g_cancellable_is_cancelled(cancellable))
    g_cancellable_cancel(cancellable);
}

/* ============== GObject Implementation ============== */

static void
fpi_device_fpc_a921_init(FpiDeviceFpcA921 *self)
{
  self->score_threshold = FPC_DEFAULT_MATCH_THRESHOLD;
}

static void
fpi_device_fpc_a921_finalize(GObject *object)
{
  FpiDeviceFpcA921 *self = FPI_DEVICE_FPC_A921(object);

  fpc_tls_cleanup(self);
  g_clear_pointer(&self->tls_send_buf, g_free);
  OPENSSL_cleanse(self->psk, sizeof(self->psk));

  if (self->enroll_samples)
  {
    g_ptr_array_free(self->enroll_samples, TRUE);
    self->enroll_samples = NULL;
  }

  G_OBJECT_CLASS(fpi_device_fpc_a921_parent_class)->finalize(object);
}

static const FpIdEntry fpc_id_table[] = {
  { .vid = FPC_VID, .pid = FPC_PID, .driver_data = 10 },
  { .vid = 0,       .pid = 0,       .driver_data = 0 },
};

static void
fpi_device_fpc_a921_class_init(FpiDeviceFpcA921Class *klass)
{
  GObjectClass *object_class = G_OBJECT_CLASS(klass);
  FpDeviceClass *dev_class = FP_DEVICE_CLASS(klass);

  object_class->finalize = fpi_device_fpc_a921_finalize;

  dev_class->id               = "fpc_a921";
  dev_class->full_name        = "FPC Fingerprint Scanner A921 (FPC1260)";
  dev_class->type             = FP_DEVICE_TYPE_USB;
  dev_class->id_table         = fpc_id_table;
  dev_class->scan_type        = FP_SCAN_TYPE_PRESS;
  dev_class->nr_enroll_stages = ENROLL_STAGES;
  dev_class->temp_hot_seconds = -1;

  dev_class->features = FP_DEVICE_FEATURE_CAPTURE |
                        FP_DEVICE_FEATURE_IDENTIFY |
                        FP_DEVICE_FEATURE_VERIFY;

  dev_class->open     = fpc_dev_open;
  dev_class->close    = fpc_dev_close;
  dev_class->enroll   = fpc_dev_enroll;
  dev_class->verify   = fpc_dev_verify;
  dev_class->identify = fpc_dev_identify;
  dev_class->capture  = fpc_dev_capture;
  dev_class->cancel   = fpc_dev_cancel;
  dev_class->suspend  = fpc_dev_suspend;
  dev_class->resume   = fpc_dev_resume;
}
