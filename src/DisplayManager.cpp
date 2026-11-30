#include "DisplayManager.h"
#include "FeatureConfig.h"
#include "Globals.h"

#if FEATURE_OLED

// SSD1306 128x32 display on a 4-wire software SPI bus.
U8G2_SSD1306_128X32_UNIVISION_F_4W_SW_SPI u8g2(U8G2_R0, 12, 11, 10, 9, 13);

// Shared state for the background render task.
static String activeLine1 = "";
static String activeLine2 = "";
static unsigned long animStartMs = 0;
static bool isEssential = false;
static TaskHandle_t displayTaskHandle = NULL;

static const int DISPLAY_WIDTH = 128;
static const unsigned long ENTER_MS = 180;
#ifdef BUILD_BANNER
static const int HEADER_RIGHT = 108;
#else
static const int HEADER_RIGHT = DISPLAY_WIDTH;
#endif

static void drawBuildBanner() {
#ifdef BUILD_BANNER
    u8g2.setFont(u8g2_font_micro_tr);
    u8g2.drawStr(110, 6, BUILD_BANNER);
#endif
}

static int scrollOffset(int width, int space, unsigned long elapsed) {
    if (width <= space) return 0;
    int maxScroll = width - space;
    unsigned long speed = 25;
    unsigned long scrollDuration = maxScroll * speed;
    unsigned long pauseStart = 400;
    unsigned long pauseEnd = 500;
    unsigned long cycle = pauseStart + scrollDuration + pauseEnd + scrollDuration;
    unsigned long t = elapsed % cycle;

    if (t < pauseStart) return 0;
    if (t < pauseStart + scrollDuration) return -((int)(t - pauseStart) / (int)speed);
    if (t < pauseStart + scrollDuration + pauseEnd) return -maxScroll;
    return -maxScroll + ((int)(t - (pauseStart + scrollDuration + pauseEnd)) / (int)speed);
}

static int enterShift(unsigned long elapsed) {
    if (elapsed >= ENTER_MS) return 0;
    long left = ENTER_MS - elapsed;
    return (int)(left * left * DISPLAY_WIDTH / (long)(ENTER_MS * ENTER_MS));
}

static void drawTitledMessage(const String &title, const String &detail, unsigned long elapsed) {
    const int titleLeft = 7;
    int shift = enterShift(elapsed);

    u8g2.drawBox(0, 1, 3, 9);
    u8g2.setFont(u8g2_font_6x10_tr);
    int titleWidth = u8g2.getStrWidth(title.c_str());
    u8g2.setClipWindow(titleLeft, 0, HEADER_RIGHT, 12);
    u8g2.drawStr(titleLeft + scrollOffset(titleWidth, HEADER_RIGHT - titleLeft, elapsed), 9, title.c_str());
    u8g2.setMaxClipWindow();

    int rule = DISPLAY_WIDTH - shift;
    if (rule > 4) {
        u8g2.drawHLine(0, 13, rule - 4);
        u8g2.drawBox(rule - 3, 12, 3, 3);
    }

    u8g2.setFont(u8g2_font_7x13B_tr);
    int detailWidth = u8g2.getStrWidth(detail.c_str());
    u8g2.drawStr(shift + scrollOffset(detailWidth, DISPLAY_WIDTH, elapsed), 28, detail.c_str());
}

static void drawSingleMessage(const String &text, unsigned long elapsed) {
    int shift = enterShift(elapsed);
    int arm = 10 - shift * 10 / DISPLAY_WIDTH;

    u8g2.drawHLine(0, 0, arm + 1);
    u8g2.drawVLine(0, 0, arm / 2 + 1);
    u8g2.drawHLine(DISPLAY_WIDTH - 1 - arm, 31, arm + 1);
    u8g2.drawVLine(DISPLAY_WIDTH - 1, 31 - arm / 2, arm / 2 + 1);

    u8g2.setFont(u8g2_font_8x13B_tr);
    int width = u8g2.getStrWidth(text.c_str());
    if (width > DISPLAY_WIDTH) {
        u8g2.setFont(u8g2_font_6x12_tr);
        width = u8g2.getStrWidth(text.c_str());
    }
    int x = width <= DISPLAY_WIDTH ? (DISPLAY_WIDTH - width) / 2 : scrollOffset(width, DISPLAY_WIDTH, elapsed);
    u8g2.drawStr(x + shift, 21, text.c_str());
}

// Continuous render loop for the OLED display.
void displayRenderTask(void *pvParameters) {
    while (1) {
        xSemaphoreTake(displayMutex, portMAX_DELAY);
        
        String t1 = activeLine1;
        String t2 = activeLine2;
        unsigned long startMs = animStartMs;
        bool keep = isEssential;

        // Any non-essential message on OLED lasts max 1 minute (60000 ms) before disappearing
        if (!keep && (t1.length() > 0 || t2.length() > 0) && (millis() - startMs >= 60000)) {
            activeLine1 = "";
            activeLine2 = "";
            t1 = "";
            t2 = "";
            u8g2.clearBuffer();
            drawBuildBanner();
            u8g2.sendBuffer();
            xSemaphoreGive(displayMutex);
            vTaskDelay(100 / portTICK_PERIOD_MS);
            continue;
        }

        // If there is no active text, keep screen cleared to prevent burn-in
        if (t1.length() == 0 && t2.length() == 0) {
            u8g2.clearBuffer();
            drawBuildBanner();
            u8g2.sendBuffer();
            xSemaphoreGive(displayMutex);
            vTaskDelay(100 / portTICK_PERIOD_MS);
            continue;
        }
        
        unsigned long elapsedMs = millis() - startMs;

        u8g2.clearBuffer();

        if (t2.length() > 0) drawTitledMessage(t1, t2, elapsedMs);
        else drawSingleMessage(t1, elapsedMs);

        drawBuildBanner();
        
        u8g2.sendBuffer();
        xSemaphoreGive(displayMutex);

        vTaskDelay(30 / portTICK_PERIOD_MS);
    }
}

// Public entry point for prompting text on the display.
void showDisplayMessage(int lines, String text1, String text2, unsigned long timeoutMs, bool requireStay) {
    // Initialize the render task on the first use.
    if (displayTaskHandle == NULL) {
        xTaskCreatePinnedToCore(displayRenderTask, "DispTask", 4096, NULL, 1, &displayTaskHandle, 1);
    }

    // Update the shared frame data safely.
    xSemaphoreTake(displayMutex, portMAX_DELAY);
    activeLine1 = text1;
    activeLine2 = (lines >= 2) ? text2 : "";
    animStartMs = millis();
    isEssential = requireStay;
    xSemaphoreGive(displayMutex);

    // Allow the caller to block briefly while the message remains visible.
    if (timeoutMs > 0) {
        vTaskDelay(timeoutMs / portTICK_PERIOD_MS);
    }
}

#else

void showDisplayMessage(int lines, String text1, String text2, unsigned long timeoutMs, bool requireStay) {
    (void)lines; (void)text1; (void)text2; (void)requireStay;
    if (timeoutMs > 0) {
        vTaskDelay(timeoutMs / portTICK_PERIOD_MS);
    }
}

#endif
