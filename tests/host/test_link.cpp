#include "LineAssembler.h"
#include "ManagementPolicy.h"
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

static int passed = 0;
static int failed = 0;
#define EXPECT(condition) do { if (condition) passed++; else { failed++; printf("    FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition); } } while (0)
#define RUN(test) do { int before = failed; test(); printf("[%s] %s\n", failed == before ? "PASS" : "FAIL", #test); } while (0)

static std::vector<std::string> feed(LineAssembler &input, const std::string &bytes, uint32_t now = 0) {
    std::vector<std::string> lines;
    for (char c : bytes) {
        if (input.push(c, now)) lines.push_back(input.line());
    }
    return lines;
}

static void test_lines_are_split_on_newlines() {
    LineAssembler input(64, 100);
    std::vector<std::string> lines = feed(input, "one\ntwo\r\n\nthr");
    EXPECT(lines.size() == 3 && lines[0] == "one" && lines[1] == "two\r" && lines[2].empty());
    lines = feed(input, "ee\n");
    EXPECT(lines.size() == 1 && lines[0] == "three");
}

static void test_a_line_of_the_exact_limit_is_accepted() {
    LineAssembler input(8, 100);
    std::vector<std::string> lines = feed(input, "12345678\n");
    EXPECT(lines.size() == 1 && lines[0] == "12345678");
}

static void test_an_oversized_line_is_dropped_whole() {
    LineAssembler input(8, 100);
    EXPECT(feed(input, "123456789tail").empty());
    EXPECT(feed(input, "\n").empty());
    std::vector<std::string> lines = feed(input, "next\n");
    EXPECT(lines.size() == 1 && lines[0] == "next");
}

static void test_a_stale_partial_line_is_discarded() {
    LineAssembler input(32, 100);
    feed(input, "old", 1000);
    std::vector<std::string> lines = feed(input, "new\n", 1101);
    EXPECT(lines.size() == 1 && lines[0] == "new");
    feed(input, "ke", 2000);
    lines = feed(input, "pt\n", 2100);
    EXPECT(lines.size() == 1 && lines[0] == "kept");
    feed(input, "gone", 3000);
    input.expire(3200);
    lines = feed(input, "\n", 3200);
    EXPECT(lines.size() == 1 && lines[0].empty());
}

static void test_time_wraparound_does_not_discard() {
    LineAssembler input(32, 100);
    feed(input, "ab", 0xFFFFFFF0u);
    std::vector<std::string> lines = feed(input, "cd\n", 0x10);
    EXPECT(lines.size() == 1 && lines[0] == "abcd");
}

static void test_an_oversized_line_expires_too() {
    LineAssembler input(4, 100);
    feed(input, "123456", 0);
    std::vector<std::string> lines = feed(input, "ok\n", 500);
    EXPECT(lines.size() == 1 && lines[0] == "ok");
}

static void test_reset_forgets_everything() {
    LineAssembler input(32, 100);
    feed(input, "done\npart");
    input.reset();
    EXPECT(input.line().empty());
    std::vector<std::string> lines = feed(input, "x\n");
    EXPECT(lines.size() == 1 && lines[0] == "x");
}

static void test_random_input_never_exceeds_the_limit() {
    LineAssembler input(50, 10);
    srand(7);
    uint32_t now = 0;
    bool bounded = true;
    for (int i = 0; i < 500000; i++) {
        now += rand() % 4;
        if (input.push((char)(rand() % 20 == 0 ? '\n' : rand() % 256), now) && input.line().size() > 50) bounded = false;
    }
    EXPECT(bounded);
}

static void test_the_cable_always_takes_the_session() {
    for (LinkId owner : {LINK_NONE, LINK_USB, LINK_BLE, LINK_NFC}) {
        EXPECT(managementMayClaim(LINK_USB, owner, true, true, 0));
    }
}

static void test_bluetooth_takes_only_a_free_or_abandoned_session() {
    EXPECT(managementMayClaim(LINK_BLE, LINK_NONE, false, false, 0));
    EXPECT(managementMayClaim(LINK_BLE, LINK_BLE, true, true, 0));
    EXPECT(!managementMayClaim(LINK_BLE, LINK_USB, true, false, 100000));
    EXPECT(!managementMayClaim(LINK_BLE, LINK_USB, false, true, 100000));
    EXPECT(!managementMayClaim(LINK_BLE, LINK_USB, false, false, LINK_TAKEOVER_IDLE_MS - 1));
    EXPECT(managementMayClaim(LINK_BLE, LINK_USB, false, false, LINK_TAKEOVER_IDLE_MS));
    EXPECT(!managementMayClaim(LINK_NONE, LINK_NONE, false, false, 100000));
}

static void test_nfc_follows_the_rules_of_bluetooth() {
    EXPECT(managementMayClaim(LINK_NFC, LINK_NONE, false, false, 0));
    EXPECT(managementMayClaim(LINK_NFC, LINK_NFC, true, true, 0));
    EXPECT(!managementMayClaim(LINK_NFC, LINK_USB, true, false, 100000));
    EXPECT(!managementMayClaim(LINK_NFC, LINK_BLE, true, false, 100000));
    EXPECT(managementMayClaim(LINK_NFC, LINK_BLE, false, false, LINK_TAKEOVER_IDLE_MS));
    EXPECT(!managementMayClaim(LINK_NFC, LINK_BLE, false, true, 100000));
    const char *usbOnly[] = {"FACTORY_RESET", "CREATE_PIN", "set_pin", "PROVISION_ATTESTATION"};
    for (const char *command : usbOnly) EXPECT(!managementCommandAllowed(LINK_NFC, command));
    const char *shared[] = {"VERIFY_PIN", "LIST_PASS", "BACKUP_EXPORT", "RESTART_SYSTEM"};
    for (const char *command : shared) EXPECT(managementCommandAllowed(LINK_NFC, command));
}

static void test_destructive_setup_commands_need_the_cable() {
    const char *usbOnly[] = {"FACTORY_RESET", "CREATE_PIN", "set_pin", "PROVISION_ATTESTATION"};
    for (const char *command : usbOnly) {
        EXPECT(!managementCommandAllowed(LINK_BLE, command));
        EXPECT(managementCommandAllowed(LINK_USB, command));
    }
    const char *shared[] = {"VERIFY_PIN", "LIST_PASS", "SHOW_PASS", "UPDATE_PIN", "BACKUP_EXPORT", "BLE_DISABLE", "RESTART_SYSTEM", ""};
    for (const char *command : shared) {
        EXPECT(managementCommandAllowed(LINK_BLE, command));
        EXPECT(!managementCommandAllowed(LINK_NONE, command));
    }
}

int main() {
    RUN(test_lines_are_split_on_newlines);
    RUN(test_a_line_of_the_exact_limit_is_accepted);
    RUN(test_an_oversized_line_is_dropped_whole);
    RUN(test_a_stale_partial_line_is_discarded);
    RUN(test_time_wraparound_does_not_discard);
    RUN(test_an_oversized_line_expires_too);
    RUN(test_reset_forgets_everything);
    RUN(test_random_input_never_exceeds_the_limit);
    RUN(test_the_cable_always_takes_the_session);
    RUN(test_bluetooth_takes_only_a_free_or_abandoned_session);
    RUN(test_nfc_follows_the_rules_of_bluetooth);
    RUN(test_destructive_setup_commands_need_the_cable);
    printf("\n%d assertions passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
