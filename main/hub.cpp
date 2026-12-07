#include <string.h>

#include <sstream>
#include <string>

#include "wifi-captiveportal.h"
#include "encryption.h"
#include "gpio.hpp"
#include "./read_write_lock/rwl.hpp"
#include "esp_log.h"
// #include "esp_heap_trace.h"
#include "cJSON.h"
#include "esp_mac.h"
#include "esp_now.h"
#include "esp_wifi.h"
#include "mqtt_client.h"
#include "nvs_flash.h"

#define BUILD_TIMESTAMP __DATE__ " " __TIME__
#define MULTILINE_STRING(...) #__VA_ARGS__

// These should be configurable
const char *MQTT_TOPIC = "FreeHouse";
#define OTA_ROOT_URI "http://files.mailed.me.uk/public/freehouse/"
// #define IO_LED_R 3
// #define IO_LED_G 4
// #define IO_LED_B 5
#define IO_BUTTON 9

#define DEVICE_TIMEOUT 20 * 60 * 1000UL  // 20 mins
#define JOIN_TIMEOUT 2 * 60 * 1000UL     // 2 mins

#define MQTT_BUFFER_SIZE 8192
// A guess at how many ms it takes for a hubStatus message to get through the MQTT broker. It is wrong a second run should pick it up. Note that testing indicates it's highly variable, from 50ms to 900ms sometimes.
#define MQTT_LATENCY 1000

const char *TAG = "ESPNOW-HUB";
static const char JOIN_DELIM[] = "\x1D";  // TODO: Remove the colon once all devices are updated

/*
ESP-NOW messages are strings:
    JOINname\x1Dtopic\x1Dinfo Pair the source MAC with the specified NAME, supporting the specified fields in JSON. Everything after the "JOIN" is encyrpted against the network passphrase to prevent random devices joining the hub. This is broadcast from the end device and processed by the hub. The :INFO is optional an informational, like a User Agent
    PACK<v><ch><rssi><0>      Sent in response to a JOIN message, confirms the pairing allowing the client to pair with the hub. 8 bytes:
                              v=PACK_VERSION, ch=the hub's home channel, rssi=int8 RSSI of the JOIN as heard by the hub. Devices that
                              predate v1 only check the first 4 bytes.
    NACK                      Unpair. Sent by the hub to a device it no longer wants (or doesn't know), and by a device to hubs it didn't choose
    {json}                    Sent from MQTT broker to end-device and from end-device to MQTT broker. Validation is done by the end-device and/or the broker. This hub doesn't validate the date


MQTT topics:
    FreeHouse/NAME          The state of the device: a message forwarded by the hub from the esp-now device to the MQTT broker (ie hub RX, )
    FreeHouse/NAME/set      Data message sent by other devices to the hub, destined for the esp-now device with the specified NAME. Note: multiple messages are shallow merged until they are delivered.
    FreeHouse               Hub status
*/

typedef uint8_t MACAddr[6];
typedef char device_name_t[32];

typedef struct {
  MACAddr mac;
  device_name_t name;
  char *info;
  int peerRssi;
  bool sentMerged;      // True if we previously received a retained set message which needs removal once delivered
  std::string pending;  // Accumulated JSON for any messages that failed to arrive at the destination device, to be sent on the next connection
  uint32_t lastSeen;    // Timestamp (esp_log time) we last saw data from this device.
  uint32_t ttl;         // Time we should consider this device absent. See DEVICE_TIMEOUT and JOIN_TIMEOUT
  bool unpair;          // Set to indicate we should be unpaired with this device. When true, we send a NACK in response to any unicast msgs from the device causing it to try to re-pair.
                        // The entry is kept (as a tombstone) until the NACK is acknowledged (see espnow_send_cb), the device starts a scan (broadcast JOIN), or the TTL expires in case the device is just dead.
} device_t;

typedef device_t device_table_t[ESP_NOW_MAX_TOTAL_PEER_NUM];
static SerializedStatic<device_table_t> *devices;
static bool hubStatusChanged = false;

static MACAddr noDevice = {0, 0, 0, 0, 0, 0};

static ENCRYPTION_KEY passKey;

static esp_mqtt_client_handle_t mqtt_client;
static uint8_t gateway_mac[6] = {0};
static char hub_ip[16] = {0};
static char hostname[32] = {0};
static wifi_config_t wifi_config = {
    .sta = {
        .ssid = "",
        .password = "",
        .threshold = {.authmode = WIFI_AUTH_WPA2_PSK},
    }};

static device_t *findDeviceMac(Locked<device_table_t> &device, const uint8_t *mac) {
  for (int i = 0; i < ESP_NOW_MAX_TOTAL_PEER_NUM; i++) {
    if (memcmp(device[i].mac, mac, sizeof(device[i].mac)) == 0) {
      // ESP_LOGI(TAG, "Found device %d " MACSTR " " MACSTR, i, MAC2STR(mac), MAC2STR(mac));
      return &device[i];
    }
  }
  return NULL;
}

static device_t *findDeviceName(Locked<device_table_t> &device, const char *name) {
  for (int i = 0; i < ESP_NOW_MAX_TOTAL_PEER_NUM; i++) {
    if (strncmp(device[i].name, name, sizeof(device_name_t)) == 0) {
      return device + i;
    }
  }
  return NULL;
}

static std::string metaJson(const device_t *dev) {
  std::stringstream s;
  char mac[20];
  sprintf(mac, MACSTR, MAC2STR(dev->mac));
  s << "{"
    "\"name\":\"" << dev->name << "\","
    "\"hub\":\"" << hub_ip << "\","
    "\"mac\":\"" << mac << "\","
    "\"rssi\":" << dev->peerRssi << ","
    "\"info\":" << (char *)(dev->info ? dev->info : "null") << ","
    "\"lastSeen\":" << (signed)(esp_log_timestamp() - dev->lastSeen)
    << "}";
  return s.str();
}

static std::string hubStatusJson(Locked<device_table_t> &device) {
  std::stringstream s;
  bool comma = false;
  char mac[20];
  snprintf(mac, sizeof(mac), MACSTR, MAC2STR(gateway_mac));
  s << "{\"hub\":\"" << hub_ip << "\","
      "\"ssid\":\"" << wifi_config.sta.ssid << "\","
      "\"name\":\"" << hostname << "\","
      "\"mac\":\"" << mac << "\","
      "\"devices\":[";
  for (int i = 0; i < ESP_NOW_MAX_TOTAL_PEER_NUM; i++) {
    const device_t *dev = &device[i];
    if (!dev->unpair && dev->name[0]) {
      if (comma) s << ",";
      comma = true;
      s << metaJson(dev);
    }
  }
  s << "]";
  s << "}";
  return s.str();
}

/** malloc'd return - caller must free */
static char *bufAs0TermString(const void *s, size_t n) {
  char *d = (char *)malloc(n + 1);
  memcpy(d, s, n);
  d[n] = 0;
  return d;
}

static uint8_t hexValue(const char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  return 0;
}

static void macFromHex12(const char *hex, MACAddr &mac, bool commas) {
  int step = commas ? 3 : 2;
  memset(mac, 0, sizeof(mac));
  for (int i = 0; i < 6; i++) {
    mac[i] = hexValue(hex[i * step]) * 16 + hexValue(hex[i * step + 1]);
  }
}

cJSON *shallow_merge(const char *dest_json_str, const char *src_json_str) {
  // Parse destination and source JSON strings
  cJSON *dest = cJSON_Parse(dest_json_str);
  cJSON *src = cJSON_Parse(src_json_str);

  if (!dest || !src) {
    printf("Error parsing JSON strings.\n");
    if (dest) cJSON_Delete(dest);
    if (src) cJSON_Delete(src);
    return NULL;
  }

  // Iterate through keys in the source object
  cJSON *src_item = src->child;
  while (src_item) {
    // Find the corresponding key in the destination object
    cJSON *dest_item = cJSON_GetObjectItem(dest, src_item->string);

    if (dest_item) {
      // Replace value in destination with value from source (shallow update)
      cJSON_ReplaceItemInObject(dest, src_item->string, cJSON_Duplicate(src_item, 1));
    } else {
      // Add new key-value pair to destination
      cJSON_AddItemToObject(dest, src_item->string, cJSON_Duplicate(src_item, 1));
    }

    src_item = src_item->next;  // Move to next key in source
  }

  // Cleanup source object
  cJSON_Delete(src);

  // ESP_LOGI(TAG, "Merged JSON: %s = %s + %s", cJSON_Print(dest), dest_json_str, src_json_str); // Print merged JSON for debugging
  return dest;  // Return merged JSON object
}

static void enumerateDevices(Locked<device_table_t> &device, cJSON *hubMsg) {
  cJSON *elt = NULL;
  auto now = esp_log_timestamp();
  cJSON_ArrayForEach(elt, hubMsg) {
    if (cJSON_IsObject(elt)) {
      cJSON *name = cJSON_GetObjectItem(elt, "name");
      cJSON *hub = cJSON_GetObjectItem(elt, "hub");
      cJSON *mac = cJSON_GetObjectItem(elt, "mac");
      cJSON *lastSeen = cJSON_GetObjectItem(elt, "lastSeen");
      cJSON *rssi = cJSON_GetObjectItem(elt, "rssi");

      // Verify both are strings before using
      if (cJSON_IsString(hub) && cJSON_IsString(mac) && cJSON_IsNumber(lastSeen) && cJSON_IsNumber(rssi)) {
        // If the message is NOT from us...
        MACAddr devMac;
        macFromHex12(mac->valuestring, devMac, true);
        // If we know about this device, and saw it **from another hub** more recently than we did, unpair it by forcing the local lastSeen to 0
        auto dev = findDeviceMac(device, devMac);
        if (dev != NULL && strcmp(hub_ip, hub->valuestring) != 0) {
          bool shouldUnpair = !dev->unpair && dev->peerRssi < rssi->valueint /*&& dev->lastSeen && lastSeen->valueint + MQTT_LATENCY < (now - dev->lastSeen)*/;
          ESP_LOGI(TAG, "Device '%s' (%s, " MACSTR ") was seen on hub %.80s (we are %s) with rssi %d %dms ago. We saw it %lums ago with rssi of %d. %s",
                    name ? name->valuestring : "?",
                    mac->valuestring, MAC2STR(devMac),
                    hub->valuestring, hub_ip,
                    rssi->valueint,
                    lastSeen->valueint + MQTT_LATENCY,
                    now - dev->lastSeen,
                    dev->peerRssi,
                    shouldUnpair ? "Unpairing" : "Keeping"
                  );
          if (shouldUnpair) {
            // This device has already connected to a different hub with a better rssi - remove on the next pass
            dev->unpair = true;
            dev->ttl = 1;
          }
        }
      } else {
        ESP_LOGI(TAG, "enumerateDevices missing mac/hub/lastSeen: 0x%x 0x%x 0x%x", mac ? mac->type : cJSON_Invalid, hub ? hub->type : cJSON_Invalid, lastSeen ? lastSeen->type : cJSON_Invalid);
      }
    } else {
      ESP_LOGI(TAG, "enumerateDevices not a JSON object: %.80s", elt->string);
    }
  }
}

static void checkPromiscuousDevices(Locked<device_table_t> &device, const char *src) {
  cJSON *hubMsg = cJSON_Parse(src);
  if (hubMsg) {
    if (cJSON_IsObject(hubMsg)) {
      auto connected = cJSON_GetObjectItem(hubMsg, "devices");
      if (cJSON_IsArray(connected)) {
        enumerateDevices(device, connected);
      } else {
        ESP_LOGW(TAG, "checkPromiscuousDevices.devices is not an array: %s", src);
      }
    } else {
      ESP_LOGW(TAG, "checkPromiscuousDevices not an array or object: %s", src);
    }
    cJSON_Delete(hubMsg);
  } else {
    ESP_LOGW(TAG, "checkPromiscuousDevices not JSON: %s", src);
  }
}

static bool mergeAndSendPending(device_t *device, const char *str) {
  // Check if the device index is valid
  if (device == NULL) {
    ESP_LOGE(TAG, "Invalid device index");
    return false;
  }

  if (!memcmp(noDevice, device->mac, sizeof(noDevice))) {
    ESP_LOGE(TAG, "Invalid device mac: " MACSTR, MAC2STR(device->mac));
    return false;
  }

  // Check if the pending string is not empty
  if (!str || strlen(str) == 0) {
    ESP_LOGE(TAG, "Empty pending string");
    return false;
  }

  // Check if the device has a pending message
  if (device->pending.length()) {
    // Merge pending messages
    auto merged = shallow_merge(device->pending.c_str(), str);
    if (merged) {
      // Print merged JSON string
      char *merged_json_str = cJSON_PrintUnformatted(merged);
      device->pending = merged_json_str;
      free(merged_json_str);
      // Free memory
      cJSON_Delete(merged);
    } else {
      device->pending = str;
    }
  } else {
    device->pending = str;
  }

  if (device->unpair) {
    // Only the NACK should be sent to a device being unpaired: espnow_send_cb treats a successful send to it as the NACK being delivered
    return true;
  }

  ESP_LOGD(TAG, "Send " MACSTR " pending (merge)", MAC2STR(device->mac));
  esp_now_send(device->mac, (const uint8_t *)device->pending.c_str(), device->pending.length() + 1);
  return true;
}

static int mqtt_client_publish(esp_mqtt_client_handle_t client, const char *topic, const char *data, int len, int qos, int retain) {
  ESP_LOGV(TAG, "mqtt_client_publish %s (%d) retain %d", topic, len, retain);
  auto r = esp_mqtt_client_publish(client, topic, data, len, qos, retain);
  if (r < 0) {
    ESP_LOGW(TAG, "mqtt_client_publish %s (%d) failed with %d", topic, len, r);
  }
  return r;
}

static void mqtt_event_handler(void *args, esp_event_base_t base,
                               int32_t event_id, void *event_data) {
  esp_mqtt_event_handle_t event = (esp_mqtt_event_handle_t)event_data;

  switch (event->event_id) {
    case MQTT_EVENT_CONNECTED: {
      hubStatusChanged = true;
      std::string topic = MQTT_TOPIC;
      topic += "/#";
      esp_mqtt_client_subscribe(mqtt_client, topic.c_str(), 1);
    } break;

    case MQTT_EVENT_DATA: {
      // Check if we're talking to ourselves, specifically we need to check the topic looks like "FreeHouse/NAME/set"
      // and the data is a JSON string. We don't care about the rest of the MQTT stuff.

      char *topic = bufAs0TermString(event->topic, event->topic_len);
      char *root = strtok(topic, "/");
      char *name = strtok(NULL, "/");
      char *subtopic = strtok(NULL, "/");
      Locked device(devices);
      device_t *dev;

      // We ARE interested in the FreeHouse topic (with no subtop [device]) as we can listen to it, and
      // if we hear that one of our devices has attached to another hub we can unpair it
      ESP_LOGD(TAG, "MQTT_EVENT_DATA %s (root %s, name %s, subtopic %s)", topic ? topic : "NULL", root ? root : "NULL", name ? name : "NULL", subtopic ? subtopic : "NULL");
      if (!name && !subtopic && root && !strcmp(root, MQTT_TOPIC)) {
        // This should be JSON array in the format returned by hubStatusJson()
        auto str = std::string(event->data, event->data_len);
        checkPromiscuousDevices(device, str.c_str());
      } else {
        if (name && !subtopic && (dev = findDeviceName(device, name)) && event->data_len == 0) {
          ESP_LOGI(TAG, "MQTT delete topic %s/%s/%s", root ? root : "?", name ? name : "?", subtopic ? subtopic : "?");
          dev->unpair = true;
          dev->ttl = 1;
        }
        else if (!name || !subtopic || strcmp(root, MQTT_TOPIC) || strcmp(subtopic, "set") || (dev = findDeviceName(device, name)) == NULL) {
          ESP_LOGV(TAG, "Ignore hub mqtt message %s/%s/%s", root ? root : "?", name ? name : "?", subtopic ? subtopic : "?");
        } else {
            if (event->data_len >= ESP_NOW_MAX_DATA_LEN_V2) {
              ESP_LOGI(TAG, "Too much data for esp-now v2: %s %80s", name, event->data);
            } else if (event->data_len) {
              auto str = std::string(event->data, event->data_len);
              if (mergeAndSendPending(dev, str.c_str())) {
                dev->sentMerged = true;
                // ESP_LOGV(TAG, "Sent merged message to %.*s", event->topic_len, event->topic);
            }
          }
        }
      }
      free(topic);
    } break;

    case MQTT_EVENT_PUBLISHED:
    case MQTT_EVENT_SUBSCRIBED:
    case MQTT_EVENT_BEFORE_CONNECT:
      break;

    default:
      ESP_LOGI(TAG, "Unhandled MQTT event: %d", event->event_id);
  }
}

static uint32_t JOIN[] = {*((const uint32_t *)"JOIN"), 0};
static uint32_t NACK[] = {*((const uint32_t *)"NACK"), 0};
#define PACK_VERSION 1

static bool isBroadcast(const uint8_t *mac) {
  static const MACAddr broadcast = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
  return memcmp(mac, broadcast, sizeof(MACAddr)) == 0;
}

/* Should only be called from within espnow_recv_cb() since we know the device is online and so there's a good chance it'll be received.
   The peer is NOT deleted here: we're in the WiFi task, so the frame isn't transmitted until we return, and deleting the peer
   first can drop it. espnow_send_cb deletes the peer (unknown device) or the device (tombstone) once the send has completed. */
static void sendNACK(const uint8_t *mac_addr) {
  if (!esp_now_is_peer_exist(mac_addr)) {
    esp_now_peer_info_t peer;
    memset(&peer, 0, sizeof(peer));
    peer.ifidx = WIFI_IF_STA;
    memcpy(&peer.peer_addr, mac_addr, sizeof(MACAddr));

    esp_now_add_peer(&peer);
  }
  ESP_LOGI(TAG, "Send " MACSTR " NACK", MAC2STR(mac_addr));
  esp_now_send(mac_addr, (uint8_t *)NACK, sizeof(NACK));
}

/* NACK a device marked for unpairing. The entry is kept until the NACK is acknowledged (espnow_send_cb), so if it's lost
   the device is NACKed again next time it contacts us, rather than being re-paired as if nothing had happened. */
static void nackDevice(device_t *dev) {
  sendNACK(dev->mac);
  // The device is alive: keep the tombstone long enough for it to contact us again if this NACK is lost
  const uint32_t keep = esp_log_timestamp() + JOIN_TIMEOUT;
  if (dev->ttl < keep) dev->ttl = keep;
}

static void removeDevice(device_t *dev) {
  MACAddr mac;
  memcpy(mac, dev->mac, sizeof(mac));

  memset(dev->name, 0, sizeof(dev->name));
  memset(dev->mac, 0, sizeof(dev->mac));
  dev->pending = "";
  dev->lastSeen = 0;
  dev->ttl = 0;
  dev->unpair = false;
  dev->peerRssi = 0;
  dev->sentMerged = false;

  if (dev->info) free(dev->info);
  dev->info = NULL;

  if (esp_now_is_peer_exist(mac)) {
    esp_now_del_peer(mac);
  }
  hubStatusChanged = true;
}

static void espnow_send_cb(const esp_now_send_info_t *tx_info, esp_now_send_status_t status) {
  Locked device(devices);
  const auto dev = findDeviceMac(device, tx_info->des_addr);

  if (dev == NULL) {
    // A NACK to a device we don't know. Now the send has completed, we no longer need the peer
    if (esp_now_is_peer_exist(tx_info->des_addr)) {
      esp_now_del_peer(tx_info->des_addr);
    }
    return;
  }

  if (dev->unpair) {
    // Nothing but NACKs are sent to a device being unpaired (see mergeAndSendPending)
    if (status == ESP_NOW_SEND_SUCCESS) {
      ESP_LOGI(TAG, "NACK delivered to %s " MACSTR ", removing", dev->name, MAC2STR(dev->mac));
      removeDevice(dev);
    } else {
      ESP_LOGI(TAG, "NACK to %s " MACSTR " not acknowledged, will NACK again on next contact", dev->name, MAC2STR(dev->mac));
    }
    return;
  }

  if (status != ESP_NOW_SEND_SUCCESS) {
    // debug, as it will be sent when the device connects with a PACK from the .pending member
    ESP_LOGD(TAG, "Send to " MACSTR " (device %s) failed", MAC2STR(tx_info->des_addr), dev ? dev->name : "?");
  } else {
    if (dev != NULL) {
      if (dev->pending.length()) {
        ESP_LOGD(TAG, "Delivered to %s: %s", dev->name, dev->pending.c_str());
        dev->pending = "";
      }
    }
  }
}

static device_t *doPairing(device_t *dev, const esp_now_recv_info_t *esp_now_info, const uint8_t *data, int len) {
  // This is a request to pair
  if (dev == NULL) {
    Locked device(devices);
    for (int i = 0; i < ESP_NOW_MAX_TOTAL_PEER_NUM; i++) {
      if (!memcmp(noDevice, device[i].mac, sizeof(noDevice))) {
        dev = &device[i];
        ESP_LOGI(TAG, "Assign " MACSTR " to slot %d [%.*s]", MAC2STR(esp_now_info->src_addr), i, len, data);
        break;
      }
    }
  }

  if (dev != NULL) {
    if (dev->unpair) {
      if (!isBroadcast(esp_now_info->des_addr)) {
        // A paired device saying hello: tell it to unpair
        nackDevice(dev);
        return dev;
      }
      // A broadcast JOIN means the device is scanning, so it has already let go of us (the NACK arrived even if we missed
      // its ack, or it disconnected for some other reason). Drop the tombstone and take part in the scan like any other hub:
      // re-pairing with us is legitimate if we are still the best choice.
      ESP_LOGI(TAG, "%s " MACSTR " is scanning, dropping unpair", dev->name, MAC2STR(dev->mac));
      removeDevice(dev);  // Leaves this slot free, so we carry on and pair into it
    }
    dev->peerRssi = esp_now_info->rx_ctrl->rssi;
    dev->lastSeen = esp_log_timestamp();
    dev->ttl = dev->lastSeen + JOIN_TIMEOUT;
    char *name = bufAs0TermString(data, len);
    ESP_LOGD(TAG, "JOIN " MACSTR ": %s", MAC2STR(esp_now_info->src_addr), name);
    strtok(name, JOIN_DELIM);
    char *hub = strtok(NULL, JOIN_DELIM);
    if (!hub || strcmp(hub, MQTT_TOPIC)) {
      // Pairing request was meant for a different network
      free(name);
      return dev;
    }
    char *info = strtok(NULL, "");
    if (info) {
      if (dev->info) free(dev->info);
      dev->info = bufAs0TermString(info, strlen(info));
    }
    memcpy(dev->mac, esp_now_info->src_addr, sizeof(MACAddr));
    strncpy(dev->name, name, sizeof(device_name_t));
    free(name);

    if (!esp_now_is_peer_exist(esp_now_info->src_addr)) {
      esp_now_peer_info_t peer;
      memset(&peer, 0, sizeof(peer));
      peer.ifidx = WIFI_IF_STA;
      memcpy(&peer.peer_addr, esp_now_info->src_addr, sizeof(MACAddr));

      esp_now_add_peer(&peer);
    }

    // Tell the device our home channel (it may hear this PACK on an adjacent channel) and how well we heard its JOIN,
    // so it can choose a hub on the weaker of the two directions
    uint8_t homeChannel = 0;
    wifi_second_chan_t second;
    if (esp_wifi_get_channel(&homeChannel, &second) != ESP_OK) homeChannel = 0;
    const uint8_t pack[8] = {'P', 'A', 'C', 'K', PACK_VERSION, homeChannel, (uint8_t)(int8_t)esp_now_info->rx_ctrl->rssi, 0};

    ESP_LOGD(TAG, "Send " MACSTR " PACK ch %u rssi %d", MAC2STR(esp_now_info->src_addr), homeChannel, esp_now_info->rx_ctrl->rssi);
    esp_now_send(esp_now_info->src_addr, pack, sizeof(pack));
    hubStatusChanged = true;
  } else {
    ESP_LOGE(TAG, "No device space for pairing %s " MACSTR, data, MAC2STR(esp_now_info->src_addr));
    sendNACK(esp_now_info->src_addr);
  }
  return dev;
}

static void espnow_recv_cb(const esp_now_recv_info_t *esp_now_info, const uint8_t *data, int len) {
  device_t *dev;
  {
    Locked device(devices);
    dev = findDeviceMac(device, esp_now_info->src_addr);
  }

  auto verb = (*(const uint32_t *)data);
  if (verb == JOIN[0]) {
    char *out;
    size_t out_len;
    if (decrypt_bytes_with_passphrase(data + 4, len - 4, passKey, &out, &out_len) == 0) {
      dev = doPairing(dev, esp_now_info, (const uint8_t *)out, out_len);
      free(out);
    } else {
      ESP_LOGI(TAG, "JOIN failed to decrypt " MACSTR, MAC2STR(esp_now_info->src_addr));
    }
    // } else if (verb == JOIN[0]) {
    //   dev = doPairing(dev, esp_now_info, data+4, len-4);
  } else if (verb == NACK[0]) {
    if (dev != NULL) {
        removeDevice(dev);
    } else {
      ESP_LOGI(TAG, "NACK from unknown device " MACSTR, MAC2STR(esp_now_info->src_addr));
    }
  } else if (*data == '{') {
    // Some JSON we need to forward to the MQTT broker
    if (dev != NULL) {
      dev->peerRssi = esp_now_info->rx_ctrl->rssi;
      dev->lastSeen = esp_log_timestamp();
      if (!dev->unpair)  // A tombstone's TTL is managed by nackDevice()
        dev->ttl = dev->lastSeen + DEVICE_TIMEOUT;

      std::string topic = MQTT_TOPIC;
      topic += "/";
      topic += dev->name;

      // We add meta data to the payload
      auto payloadData = std::string((const char *)data, len);
      cJSON *payload = cJSON_Parse(payloadData.c_str());
      if (payload) {
        cJSON *meta = cJSON_Parse(metaJson(dev).c_str());
        cJSON_AddItemToObject(payload, "meta", meta);
        const auto jsonBuf = cJSON_PrintUnformatted(payload);
        cJSON_Delete(payload);
        mqtt_client_publish(mqtt_client, topic.c_str(), jsonBuf, 0, 1, 1);
        free(jsonBuf);
        if (dev->sentMerged) {
          topic += "/set";
          // ESP_LOGI(TAG, "Delete MQTT %s message now it has processed by the end device", topic.c_str());
          mqtt_client_publish(mqtt_client, topic.c_str(), NULL, 0, 1, 0);
        }
        hubStatusChanged = true;
      } else {
        ESP_LOGW(TAG, "Failed to parse JSON: %*.s", len, data);
      }
      if (dev->unpair) {
        nackDevice(dev);
        return;
      }
    } else {
      ESP_LOGI(TAG, "NACK data from unknown device " MACSTR " %.*s", MAC2STR(esp_now_info->src_addr), len, data);
      sendNACK(esp_now_info->src_addr);
    }
  } else {
    ESP_LOGI(TAG, "Unknown message from " MACSTR " %s", MAC2STR(esp_now_info->src_addr), data);
    sendNACK(esp_now_info->src_addr);
  }

  if (dev != NULL && !dev->unpair) {
    if (dev->pending.length()) {
      ESP_LOGD(TAG, "Send " MACSTR " pending (recv)", MAC2STR(esp_now_info->src_addr));
      esp_now_send(dev->mac, (const uint8_t *)dev->pending.c_str(), dev->pending.length() + 1);
    }
  }
}

static EventGroupHandle_t wifi_event_group;
#define WIFI_CONNECTED_BIT BIT0

// Event handler for WiFi and IP events
static void event_handler(void *arg, esp_event_base_t event_base, int32_t event_id, void *event_data) {
  if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_START) {
    ESP_LOGI(TAG, "WiFi started, connecting...");
    esp_wifi_connect();
  } else if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_CONNECTED) {
    ESP_LOGI(TAG, "WiFi connected.");
  } else if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_DISCONNECTED) {
    ESP_LOGE(TAG, "WiFi disconnected. Retrying...");
    esp_wifi_connect();
  } else if (event_base == IP_EVENT && event_id == IP_EVENT_STA_GOT_IP) {
    ip_event_got_ip_t *event = (ip_event_got_ip_t *)event_data;
    ESP_LOGI(TAG, "Got IP: " IPSTR, IP2STR(&event->ip_info.ip));
    xEventGroupSetBits(wifi_event_group, WIFI_CONNECTED_BIT);
  }
}

class ConfigPortal : public HttpGetHandler {
 protected:
  bool startsWith(const char *search, const char *match) {
    return strncmp(search, match, strlen(match)) == 0;
  }

  static void unencode(char *buf, const char *src, int size) {
    while (*src && size) {
      if (*src == '%') {
        auto msn = hexValue(src[1]);
        auto lsn = hexValue(src[2]);
        src += 3;
        *buf++ = (char)(msn * 16 + lsn);
      } else {
        *buf++ = *src++;
        size--;
      }
    }
    *buf = 0;
  }

  void redirectHome(httpd_req_t *req) {
    httpd_resp_set_status(req, "307 Temporary Redirect");
    httpd_resp_set_hdr(req, "Location", is_captive_portal_active() ? get_portal_redirect_url() : "/");
    httpd_resp_send(req, "Redirect", HTTPD_RESP_USE_STRLEN);
  }

 public:
  wifi_sta_config_t &sta;
  char *mqtt_server;

  ConfigPortal(wifi_sta_config_t &sta, char *mqtt_server) : sta(sta), mqtt_server(mqtt_server) {
  }

  esp_err_t getHandler(httpd_req_t *req) {
    if (startsWith(req->uri, "/close")) {
      httpd_resp_set_status(req, "307 Temporary Redirect");
      httpd_resp_set_hdr(req, "Location", is_captive_portal_active() ? get_portal_redirect_url() : "/");
      httpd_resp_send(req, NULL, 0);  // No response body needed
      // Delay to flush response
      vTaskDelay(100 / portTICK_PERIOD_MS);
      esp_restart();
    } else if (startsWith(req->uri, "/set-wifi/")) {
      char input_param[sizeof(req->uri)];
      strncpy(input_param, req->uri + 10, sizeof(req->uri));
      strtok(input_param, "-");
      const char *in_pwd = strtok(NULL, "-");
      const char *in_mqtt = strtok(NULL, "-");

      unencode((char *)sta.ssid, input_param, sizeof(sta.ssid));
      if (in_pwd) unencode((char *)sta.password, in_pwd, sizeof(sta.password));
      if (in_mqtt) unencode(mqtt_server, in_mqtt, 64);
      if (strlen((const char *)sta.ssid) && in_pwd && strlen((const char *)sta.password) && in_mqtt && strlen(mqtt_server)) {
        nvs_handle_t nvs_handle;
        if (nvs_open("storage", NVS_READWRITE, &nvs_handle) == ESP_OK) {
          ESP_LOGI(TAG, "Confirmed config ssid %s mqtt %s", sta.ssid, mqtt_server);
          nvs_set_str(nvs_handle, "ssid", (const char *)sta.ssid);
          nvs_set_str(nvs_handle, "wifipwd", (const char *)sta.password);
          nvs_set_str(nvs_handle, "mqtt", mqtt_server);
          nvs_close(nvs_handle);
        }
        redirectHome(req);
        return ESP_OK;
      }
    } else if (startsWith(req->uri, "/set-passphrase/")) {
      char passphrase[64];
      unencode(passphrase, req->uri + 16, sizeof(passphrase));
      if (strlen(passphrase) && get_key_for_passphrase(passphrase, passKey) == 0) {
        nvs_handle_t nvs_handle;
        if (nvs_open("storage", NVS_READWRITE, &nvs_handle) == ESP_OK) {
          nvs_set_blob(nvs_handle, "passkey", passKey, sizeof(passKey));
          nvs_close(nvs_handle);
        }
        redirectHome(req);
        return ESP_OK;
      }
    } else if (startsWith(req->uri, "/unpair/")) {
      MACAddr mac;
      macFromHex12(req->uri + 8, mac, false);
      Locked device(devices);
      auto dev = findDeviceMac(device, mac);
      if (dev != NULL) {
        dev->unpair = true;
        // Long enough for the device to wake and be NACKed even with a long sleep_time
        dev->ttl = esp_log_timestamp() + DEVICE_TIMEOUT;
        redirectHome(req);
        return ESP_OK;
      }
    } else if (startsWith(req->uri, "/otaupdate/")) {
      MACAddr mac;
      macFromHex12(req->uri + 11, mac, false);
      Locked device(devices);
      auto dev = findDeviceMac(device, mac);
      if (dev != NULL) {
        std::string otaJson = "{\"ota\":{\"url\":\"" OTA_ROOT_URI "\",\"ssid\":\""
              + std::string((const char *)sta.ssid)
              + "\",\"pwd\":\""
              + std::string((const char *)sta.password)
              + "\"}}";
        mergeAndSendPending(dev, otaJson.c_str());
      }
      redirectHome(req);
      return ESP_OK;
    } else if (strcmp(req->uri, "") && strcmp(req->uri, "/")) {
      ESP_LOGI(TAG, "Http unknown URL%s", req->uri);
      httpd_resp_set_status(req, "404 Not found");
      httpd_resp_send(req, "404 Not found", HTTPD_RESP_USE_STRLEN);
      return ESP_OK;
    }

    // Send back the current status
    httpd_resp_set_type(req, "text/html");

    auto now = esp_log_timestamp();
    std::stringstream html;
    html << "<!DOCTYPE html>"
            "<html>"
            "<head>"
            "<meta charset=\"UTF-8\">"
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
            "<title>" << hostname << "</title>"
            "<style>* { font-family: sans-serif; } button { display: block; margin: 0.5em; }</style>"
            "<script>"

            MULTILINE_STRING(
            async function action(url) {
              fetch(url).then(response => {
                if (!response.ok) {
                  alert("Action failed: " + response.statusText);
                }
              }).catch(error => {
                alert("Error: " + error);
              }). finally(() => {
                  window.location.href = "/";
              });
            }

            async function setNetName(elt) {
              elt.disabled = true;
              const n = prompt("Enter the new FreeHouse network passphrase");
              if (n) {
                await fetch("/set-passphrase/"+encodeURIComponent(n));
              }
              elt.disabled = false;
            }

            async function setConfig(elt) {
              elt.disabled = true;
              const u = "/set-wifi/"+encodeURIComponent("ssid,pwd,mqtt".split(",").map(id => document.getElementById(id).value).join("-"));
              await fetch(u);
              elt.disabled = false;
            }

            function ota_upload(elt) {
              elt.disabled = true;
              const input = document.getElementById('firmware');
              if (!input.files.length || !(input.files[0] instanceof Blob)) {
                alert('Please select a file.');
                return;
              }

              const file = input.files[0];
              const xhr = new XMLHttpRequest();

              // Optional: Show progress in the console; replace with UI update as needed
              xhr.upload.onprogress = function(event) {
                if (event.lengthComputable) {
                  const percentComplete = (event.loaded / event.total) * 100;
                  elt.textContent = (`${percentComplete.toFixed(2)}% complete`);
                } else {
                  elt.textContent = (`Uploaded ${event.loaded} bytes`);
                }
              };

              xhr.onload = function() {
                elt.textContent = 'Upload\n\n' + xhr.statusText;
                elt.disabled = false;
              };

              xhr.open('POST', '/ota', true);
              xhr.send(file);
            }

            function showScanOverlay(nets) {
                var existing = document.getElementById('scan_overlay');
                if (existing) existing.remove();
                var overlay = document.createElement('div');
                overlay.id = 'scan_overlay';
                overlay.style.cssText = 'position:fixed;top:0;left:0;right:0;bottom:0;background:rgba(0,0,0,0.5);display:flex;align-items:center;justify-content:center;z-index:100';
                var box = document.createElement('div');
                box.style.cssText = 'background:#fff;padding:1em;border-radius:8px;max-width:320px;width:90%;max-height:80vh;overflow-y:auto';
                var title = document.createElement('h3');
                title.textContent = 'Select Network';
                title.style.margin = '0 0 0.5em';
                box.appendChild(title);
                if (nets.length === 0) {
                    var p = document.createElement('p');
                    p.textContent = 'No networks found';
                    box.appendChild(p);
                }
                nets.forEach(function(net) {
                    var row = document.createElement('div');
                    row.style.cssText = 'padding:0.5em;cursor:pointer;border-bottom:1px solid #eee;display:flex;justify-content:space-between;align-items:center';
                    var name = document.createElement('span');
                    name.textContent = net.ssid;
                    var rssi = document.createElement('span');
                    rssi.style.cssText = 'color:#888;font-size:0.85em;margin-left:1em;white-space:nowrap';
                    rssi.textContent = net.rssi + ' dBm';
                    row.appendChild(name);
                    row.appendChild(rssi);
                    row.onclick = function() {
                        document.getElementById('ssid').value = net.ssid;
                        overlay.remove();
                    };
                    box.appendChild(row);
                });
                var closeBtn = document.createElement('button');
                closeBtn.textContent = 'Cancel';
                closeBtn.style.cssText = 'display:block;margin-top:0.5em';
                closeBtn.onclick = function() { overlay.remove(); };
                box.appendChild(closeBtn);
                overlay.appendChild(box);
                overlay.onclick = function(e) { if (e.target === overlay) overlay.remove(); };
                document.body.appendChild(overlay);
            }

            function scanWifi() {
                var btn = document.getElementById('scan_btn');
                btn.disabled = true;
                btn.textContent = 'Scanning...';
                function done() { btn.disabled = false; btn.textContent = 'Scan'; }
                fetch('/scan').then(function(res) { return res.json(); }).then(function(nets) {
                    done();
                    showScanOverlay(nets);
                }).catch(function() {
                    done();
                    alert('Scan failed');
                });
            }
            )

            "</script>"
            "</head>"
            "<body>"
            "<h1>" << hostname << " (" << hub_ip << ")</h1>"
            "<h2>Devices</h2>"
            "<table>"
            "<tr><th>Unpair</th><th>Name</th><th>Model</th><th>Last seen</th><th>Rssi</th><th>Build</th><th>state</th><th>Update</th></tr>";

    {
      Locked device(devices);
      for (int i = 0; i < ESP_NOW_MAX_TOTAL_PEER_NUM; i++) {
        if (device[i].name[0]) {
          char mac[20];
          sprintf(mac, "%02x%02x%02x%02x%02x%02x", MAC2STR(device[i].mac));
          html << "<tr><td>";
          if (!device[i].unpair)
            html << "<button onclick='action(\"/unpair/" << mac << "\")'>&#128465;</button>";

          html << "</td><td>" << device[i].name << "</td>"
            "<td><script>document.currentScript.replaceWith(" << (device[i].info ? device[i].info : "{ model:'?'}") << ".model)</script>" << "</td>"
            "<td><script>document.currentScript.replaceWith(new Date(Date.now()-" << (signed)(now - device[i].lastSeen) << ").toLocaleString())</script></td>"
            "<td>" << device[i].peerRssi << "</td>"
            "<td><script>document.currentScript.replaceWith(" << (device[i].info ? device[i].info : "{ build:'?'}") << ".build)</script>" << "</td>"
            "<td><script>document.currentScript.replaceWith(String(" << (device[i].info ? device[i].info : "{ state_version:'?'}") << ".state_version))</script>" << "</td>"
            "<td><button onclick='action(\"/otaupdate/" << mac << "\")'>&#x2913;</button></td>"
            "</tr>";
        }
      }
    }

    html << "</table>"
            "<h2>WiFi & MQTT</h2>"
            "<table>"
            "<tr><td>WiFi SSID</td><td><input id='ssid' value='" << sta.ssid << "'><button id='scan_btn' onclick='scanWifi()' style='display:inline;margin:0 0 0 0.5em'>Scan</button></td></tr>"
            "<tr><td>WiFi password</td><td><input id='pwd' value='" << sta.password << "'></td></tr>"
            "<tr><td>MQTT server</td><td><input id='mqtt' value='" << mqtt_server << "'></td></tr>"
            "</table>"
            "<button onclick='setConfig(this)'>Save</button>"
            "<button onclick='setNetName(this)'>Set FreeHouse network name</button>"
            "<button onclick='window.location.href = \"/close/\"'>Restart</button>"
            "<h2>OTA Update</h2>"
            "<div>"
            "  <input type='file' id='firmware'>"
            "  <button onclick='ota_upload(this)'>Update</button>"
            "</div>"
            "<div>Current: " BUILD_TIMESTAMP "</div>"
            "</body></html>";

    httpd_resp_send(req, html.str().c_str(), HTTPD_RESP_USE_STRLEN);
    return ESP_OK;
  }
};

extern "C" void app_main(void) {
  esp_log_level_set(TAG, ESP_LOG_INFO);
  //  esp_log_level_set("*", ESP_LOG_INFO);

  // Initialize NVS
  esp_err_t ret = nvs_flash_init();
  if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
    ESP_ERROR_CHECK(nvs_flash_erase());
    ret = nvs_flash_init();
  }
  ESP_ERROR_CHECK(ret);

  static device_table_t _devices;
  devices = new SerializedStatic(_devices);

  ESP_LOGI(TAG, "Startup. Build: " BUILD_TIMESTAMP);

  // Initialize TCP/IP stack and WiFi
  ESP_ERROR_CHECK(esp_netif_init());
  ESP_ERROR_CHECK(esp_event_loop_create_default());

  GPIO::pinMode(IO_BUTTON, INPUT);

  // If no config, start the captive portal
  size_t len;

  nvs_handle_t nvs_handle = -1;
  char mqtt_uri[64] = {0};
  bool sta_failed = false;  // Credentials exist but the AP couldn't be reached
  if (nvs_open("storage", NVS_READWRITE, &nvs_handle) != ESP_OK
    || ((len = sizeof(wifi_config.sta.ssid)), (nvs_get_str(nvs_handle, "ssid", (char *)wifi_config.sta.ssid, &len) != ESP_OK))
    || ((len = sizeof(wifi_config.sta.password)), (nvs_get_str(nvs_handle, "wifipwd", (char *)wifi_config.sta.password, &len) != ESP_OK))
    || ((len = sizeof(mqtt_uri)), (nvs_get_str(nvs_handle, "mqtt", mqtt_uri, &len) != ESP_OK))) {
    if (nvs_handle != -1) nvs_close(nvs_handle);

  no_net_start_captive_portal:
    ESP_LOGI(TAG, "No wifi credentials found");
    // Start captive portal which sets nvs keys
    mqtt_uri[sizeof(mqtt_uri) - 1] = 0;
    wifi_config.sta.ssid[sizeof(wifi_config.sta.ssid) - 1] = 0;
    wifi_config.sta.password[sizeof(wifi_config.sta.password) - 1] = 0;

    auto portal = new ConfigPortal(wifi_config.sta, mqtt_uri);
    // If the configured AP was just unreachable, watch for it and restart when it returns
    start_captive_portal(portal, "FreeHouse-HUB", sta_failed ? (const char *)wifi_config.sta.ssid : nullptr);

    while (true) {
      vTaskDelay(1000 / portTICK_PERIOD_MS);
    }
  }

  if (nvs_handle != -1) {
    len = sizeof(passKey);
    if (nvs_get_blob(nvs_handle, "passkey", passKey, &len) != ESP_OK || len != sizeof(passKey)) {
      memset(passKey, 0, sizeof(passKey));
      ESP_LOGI(TAG, "No passkey found");
    } else {
      ESP_LOGI(TAG, "Passkey loaded: " MACSTR, MAC2STR(passKey));
    }

    nvs_close(nvs_handle);
  }

  esp_read_mac(gateway_mac, ESP_MAC_WIFI_STA);

  esp_netif_t *netif = esp_netif_create_default_wifi_sta();  // Create default STA interface
  unsigned int mac_hash = 0;
  for (int i = 0; i < sizeof(gateway_mac); i++) {
    mac_hash += gateway_mac[i];
  }
  snprintf(hostname, sizeof(hostname), "freehouse-hub-%03u", mac_hash % 1000);
  esp_netif_set_hostname(netif, hostname);  // Set hostname for the STA interface

  wifi_event_group = xEventGroupCreate();

  // Register event handler
  esp_event_handler_instance_t wifi_handler_inst, ip_handler_inst;
  ESP_ERROR_CHECK(esp_event_handler_instance_register(WIFI_EVENT, ESP_EVENT_ANY_ID, &event_handler, NULL, &wifi_handler_inst));
  ESP_ERROR_CHECK(esp_event_handler_instance_register(IP_EVENT, IP_EVENT_STA_GOT_IP, &event_handler, NULL, &ip_handler_inst));

  wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
  ESP_ERROR_CHECK(esp_wifi_init(&cfg));
  // wifi_country_t country = {
  //   .cc = "EU",           // Country code for Europe
  //   .schan = 1,           // Start channel must be 1
  //   .nchan = 13,          // Number of channels allowed in EU (channels 1 to 13)
  //   .policy = WIFI_COUNTRY_POLICY_MANUAL  // Use manual policy to enforce these settings
  // };
  // esp_wifi_set_country(&country);

  ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));

  ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wifi_config));

  // Start WiFi
  ESP_ERROR_CHECK(esp_wifi_set_ps(WIFI_PS_NONE));
  ESP_ERROR_CHECK(esp_wifi_start());

  ESP_LOGI(TAG, "Connecting to WiFi %s", wifi_config.sta.ssid);
  // Allow 5 minutes: after a power cut the router may take a while to come back
  if (xEventGroupWaitBits(wifi_event_group, WIFI_CONNECTED_BIT, pdFALSE, pdTRUE, pdMS_TO_TICKS(5 * 60 * 1000)) & WIFI_CONNECTED_BIT) {
    ESP_LOGI(TAG, "Connected to WiFi %s", wifi_config.sta.ssid);
  } else {
    ESP_LOGE(TAG, "Failed to connect to WiFi %s", wifi_config.sta.ssid);
    // Tear down STA before starting the soft-AP. Unregister our handler first: the
    // portal's scans briefly enable STA, and STA_START would trigger connects.
    esp_event_handler_instance_unregister(WIFI_EVENT, ESP_EVENT_ANY_ID, wifi_handler_inst);
    esp_event_handler_instance_unregister(IP_EVENT, IP_EVENT_STA_GOT_IP, ip_handler_inst);
    esp_wifi_stop();
    esp_wifi_deinit();
    sta_failed = true;
    goto no_net_start_captive_portal;
  }

  // Get MAC address
  ESP_ERROR_CHECK(esp_wifi_get_mac(WIFI_IF_STA, gateway_mac));

  uint8_t primary_channel;
  wifi_second_chan_t secondary_channel = WIFI_SECOND_CHAN_NONE;
  esp_err_t result = esp_wifi_get_channel(&primary_channel, &secondary_channel);

  if (result != ESP_OK) {
    ESP_LOGE(TAG, "Failed to get channel: %d", result);
    return;
  }

  esp_netif_ip_info_t ip_info;
  ESP_ERROR_CHECK_WITHOUT_ABORT(esp_netif_get_ip_info(netif, &ip_info));
  snprintf(hub_ip, sizeof(hub_ip), IPSTR, IP2STR(&ip_info.ip));

  ESP_LOGI(TAG,
           "WiFi connected %s: Primary channel: %d, Secondary channel: %d, IP %s, MAC " MACSTR,
           wifi_config.sta.ssid,
           primary_channel,
           secondary_channel,
           hub_ip,
           MAC2STR(gateway_mac));

  // Initialize ESP-NOW
  ESP_ERROR_CHECK(esp_now_init());
  ESP_ERROR_CHECK(esp_now_register_recv_cb(espnow_recv_cb));
  ESP_ERROR_CHECK(esp_now_register_send_cb(espnow_send_cb));

  // Initialize MQTT
  std::string mqtt = "mqtt://";
  mqtt += mqtt_uri;
  esp_mqtt_client_config_t mqtt_cfg = {
      .broker = {.address = {.uri = mqtt.c_str()}},
      .network = {.disable_auto_reconnect = false},
      .buffer = {.size = MQTT_BUFFER_SIZE, .out_size = MQTT_BUFFER_SIZE},
      .outbox = {.limit = MQTT_BUFFER_SIZE}};

  mqtt_client = esp_mqtt_client_init(&mqtt_cfg);
  ESP_ERROR_CHECK_WITHOUT_ABORT(esp_mqtt_client_register_event(mqtt_client, (esp_mqtt_event_id_t)ESP_EVENT_ANY_ID, mqtt_event_handler, NULL));
  ESP_ERROR_CHECK_WITHOUT_ABORT(esp_mqtt_client_start(mqtt_client));

  // Normal mode - no captive portal
  auto portal = new ConfigPortal(wifi_config.sta, mqtt_uri);
  start_web_server(portal);

  int pressed = 0;
  // static heap_trace_record_t trace_record[10]; // Must be in internal RAM
  // heap_trace_init_standalone(trace_record, 10);
  // heap_trace_start(HEAP_TRACE_LEAKS);

  uint32_t lastFree = 0;
  while (1) {
    auto button = GPIO::digitalRead(IO_BUTTON);
    if (button == 0) {
      // Check for BOOT button, clear the nvs and restart
      if (++pressed == 10) {
        nvs_open("storage", NVS_READWRITE, &nvs_handle);
        nvs_erase_key(nvs_handle, "ssid");
        nvs_erase_key(nvs_handle, "wifipwd");
        nvs_erase_key(nvs_handle, "mqtt");
        nvs_close(nvs_handle);
        esp_restart();
      }
      vTaskDelay(250 / portTICK_PERIOD_MS);
    } else {
      pressed = 0;
      vTaskDelay(1000 / portTICK_PERIOD_MS);
      auto thisFree = esp_get_free_heap_size();
      if (lastFree != thisFree) {
        lastFree = thisFree;
        ESP_LOGV(TAG, "Free heap %lu", thisFree);
      }
      // heap_trace_dump();
    }

    std::string json;
    {
      Locked device(devices);
      auto now = esp_log_timestamp();
      for (int i = 0; i < ESP_NOW_MAX_TOTAL_PEER_NUM; i++) {
        auto dev = &device[i];
        if (dev->name[0] && (dev->ttl && now > dev->ttl)) {
          ESP_LOGI(TAG, "Unpair %s " MACSTR " (%lu > %lu)", dev->name, MAC2STR(dev->mac), now, dev->ttl);
          removeDevice(dev);
          hubStatusChanged = true;
        }
      }
      if (hubStatusChanged) {
        json = hubStatusJson(device);
        hubStatusChanged = false;
      }
    }
    if (json.length() > 0)
      mqtt_client_publish(mqtt_client, MQTT_TOPIC, json.c_str(), 0, 1, 0);
  }
}
