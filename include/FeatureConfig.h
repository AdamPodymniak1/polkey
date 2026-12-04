#ifndef FEATURE_CONFIG_H
#define FEATURE_CONFIG_H

#if (defined(FIDO_TEST_AUTO_UP) || defined(ALLOW_ATTESTATION_PROVISIONING_CMD) || defined(FIDO_DEBUG_CDC)) && !defined(POLKEY_NONRELEASE_BUILD)
#error "Test, provisioning and debug flags are only allowed in the *-test, *-bench and *-debug environments"
#endif

#ifdef FIDO_TEST_AUTO_UP
#define BUILD_BANNER "TEST"
#elif defined(POLKEY_NONRELEASE_BUILD)
#define BUILD_BANNER "DEV"
#endif

#ifndef FEATURE_OLED
#define FEATURE_OLED 1
#endif

#ifndef FEATURE_BLE
#define FEATURE_BLE 1
#endif

#ifndef FEATURE_NFC
#define FEATURE_NFC 1
#endif

#ifndef NFC_SCK_PIN
#define NFC_SCK_PIN 14
#endif
#ifndef NFC_MISO_PIN
#define NFC_MISO_PIN 46
#endif
#ifndef NFC_MOSI_PIN
#define NFC_MOSI_PIN 7
#endif
#ifndef NFC_SS_PIN
#define NFC_SS_PIN 6
#endif
#ifndef NFC_IRQ_PIN
#define NFC_IRQ_PIN 5
#endif
#ifndef NFC_RST_PIN
#define NFC_RST_PIN -1
#endif

#ifndef FEATURE_PASSWORD_MANAGER
#define FEATURE_PASSWORD_MANAGER 1
#endif

#if defined(USER_AUTH_FINGERPRINT) && defined(USER_AUTH_BUTTON)
#error "Select only one of USER_AUTH_FINGERPRINT or USER_AUTH_BUTTON"
#endif
#if !defined(USER_AUTH_FINGERPRINT) && !defined(USER_AUTH_BUTTON)
#define USER_AUTH_FINGERPRINT
#endif

#ifdef USER_AUTH_BUTTON
#define AUTH_BUTTON_ONLY 1
#define HAS_FINGERPRINT 0
#else
#define AUTH_BUTTON_ONLY 0
#define HAS_FINGERPRINT 1
#endif

#ifndef AUTH_BUTTON_PIN
#define AUTH_BUTTON_PIN 8
#endif

#ifndef BLE_BUTTON_PIN
#define BLE_BUTTON_PIN 15
#endif

#if FEATURE_BLE && AUTH_BUTTON_ONLY && BLE_BUTTON_PIN == AUTH_BUTTON_PIN
#error "BLE_BUTTON_PIN and AUTH_BUTTON_PIN must differ"
#endif

#if FEATURE_BLE && (BLE_BUTTON_PIN == 4 || BLE_BUTTON_PIN == 16 || BLE_BUTTON_PIN == 17) && HAS_FINGERPRINT
#error "BLE_BUTTON_PIN collides with the fingerprint sensor"
#endif

#if AUTH_BUTTON_ONLY
#define UI_PROMPT_PLACE  "PRESS BUTTON"
#define UI_PROMPT_VERIFY "PRESS BUTTON"
#define UI_PROMPT_TOUCH  "PRESS BUTTON"
#else
#define UI_PROMPT_PLACE  "PLACE FINGER"
#define UI_PROMPT_VERIFY "VERIFY FINGER"
#define UI_PROMPT_TOUCH  "TOUCH SENSOR"
#endif

#endif
