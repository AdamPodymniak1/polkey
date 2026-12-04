#include "CtapNfc.h"
#include "NfcLink.h"
#include "TransportArbiter.h"
#include <cstdio>
#include <cstring>
#include <vector>

static int passed = 0;
static int failed = 0;
#define EXPECT(condition) do { if (condition) passed++; else { failed++; printf("    FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition); } } while (0)
#define RUN(test) do { int before = failed; test(); printf("[%s] %s\n", failed == before ? "PASS" : "FAIL", #test); } while (0)

typedef std::vector<uint8_t> Bytes;

static uint8_t requestStorage[FIDO_NFC_MAX_REQUEST];
static uint8_t responseStorage[FIDO_NFC_MAX_RESPONSE];

static Bytes pattern(size_t length) {
    Bytes data(length);
    for (size_t i = 0; i < length; i++) data[i] = (uint8_t)(i * 5 + 1);
    return data;
}

static Bytes shortApdu(uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2, const Bytes &data, int le = -1) {
    Bytes apdu = {cla, ins, p1, p2};
    if (!data.empty()) {
        apdu.push_back((uint8_t)data.size());
        apdu.insert(apdu.end(), data.begin(), data.end());
    }
    if (le >= 0) apdu.push_back((uint8_t)le);
    return apdu;
}

static Bytes extendedApdu(uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2, const Bytes &data, bool le) {
    Bytes apdu = {cla, ins, p1, p2, 0x00, (uint8_t)(data.size() >> 8), (uint8_t)data.size()};
    apdu.insert(apdu.end(), data.begin(), data.end());
    if (le) {
        apdu.push_back(0);
        apdu.push_back(0);
    }
    return apdu;
}

struct Reader {
    FidoNfcSession session{requestStorage, sizeof(requestStorage), responseStorage, sizeof(responseStorage)};
    Bytes send(const Bytes &apdu, size_t *producedOut = nullptr) {
        uint8_t out[FIDO_NFC_CHUNK + 16];
        size_t produced = session.handle(apdu.data(), apdu.size(), out, sizeof(out));
        if (producedOut) *producedOut = produced;
        return Bytes(out, out + produced);
    }
    uint16_t sw(const Bytes &reply) { return reply.size() < 2 ? 0 : (uint16_t)((reply[reply.size() - 2] << 8) | reply[reply.size() - 1]); }
    Bytes select() {
        Bytes aid = {0xA0, 0x00, 0x00, 0x06, 0x47, 0x2F, 0x00, 0x01};
        return send(shortApdu(0x00, 0xA4, 0x04, 0x00, aid));
    }
};

static void test_select_answers_with_the_version_string() {
    Reader reader;
    Bytes reply = reader.select();
    Bytes expected = {'U', '2', 'F', '_', 'V', '2', 0x90, 0x00};
    EXPECT(reply == expected);
    EXPECT(reader.session.selected());
}

static void test_foreign_applet_is_refused_and_deselects() {
    Reader reader;
    reader.select();
    Bytes other = {0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01};
    Bytes reply = reader.send(shortApdu(0x00, 0xA4, 0x04, 0x00, other));
    EXPECT(reader.sw(reply) == FIDO_NFC_SW_NOT_FOUND);
    EXPECT(!reader.session.selected());
    reply = reader.send(shortApdu(0x80, 0x10, 0x80, 0x00, {0x04}));
    EXPECT(reader.sw(reply) == FIDO_NFC_SW_CONDITIONS);
}

static void test_commands_before_select_are_refused() {
    Reader reader;
    Bytes reply = reader.send(shortApdu(0x80, 0x10, 0x80, 0x00, {0x04}));
    EXPECT(reader.sw(reply) == FIDO_NFC_SW_CONDITIONS);
    EXPECT(!reader.session.ready());
}

static void test_malformed_apdus_are_rejected() {
    Reader reader;
    reader.select();
    Bytes truncated = {0x80, 0x10, 0x80};
    EXPECT(reader.sw(reader.send(truncated)) == FIDO_NFC_SW_WRONG_LENGTH);
    Bytes lying = {0x80, 0x10, 0x80, 0x00, 0x05, 0x01, 0x02};
    EXPECT(reader.sw(reader.send(lying)) == FIDO_NFC_SW_WRONG_LENGTH);
    Bytes emptyExtended = {0x80, 0x10, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    EXPECT(reader.sw(reader.send(emptyExtended)) == FIDO_NFC_SW_WRONG_LENGTH);
    EXPECT(!reader.session.busy());
}

static void test_get_info_runs_through_keepalive_polling() {
    Reader reader;
    reader.select();
    Bytes reply = reader.send(shortApdu(0x80, 0x10, 0x80, 0x00, {0x04}, 0));
    EXPECT(reply == Bytes({0x91, 0x00}));
    EXPECT(reader.session.ready());
    EXPECT(reader.session.take());
    EXPECT(reader.session.length() == 1 && reader.session.data()[0] == 0x04 && reader.session.kind() == FIDO_NFC_CTAP2);
    Bytes poll = {0x80, 0x11, 0x00, 0x00};
    EXPECT(reader.send(poll) == Bytes({0x91, 0x00}));
    reader.session.setUserPresenceNeeded(true);
    EXPECT(reader.send(poll) == Bytes({0x91, 0x01}));
    reader.session.setUserPresenceNeeded(false);
    EXPECT(reader.send(poll) == Bytes({0x91, 0x00}));
    Bytes answer = {0x00, 0xA1, 0x01, 0x02};
    EXPECT(reader.session.complete(reader.session.generation(), answer.data(), answer.size()));
    Bytes finalReply = reader.send(poll);
    Bytes expected = answer;
    expected.push_back(0x90);
    expected.push_back(0x00);
    EXPECT(finalReply == expected);
    EXPECT(!reader.session.busy() && !reader.session.responseReady());
    EXPECT(reader.sw(reader.send(poll)) == FIDO_NFC_SW_CONDITIONS);
}

static void test_command_chaining_reassembles_the_request() {
    Reader reader;
    reader.select();
    Bytes payload = pattern(600);
    size_t at = 0;
    while (payload.size() - at > 200) {
        Bytes chunk(payload.begin() + at, payload.begin() + at + 200);
        EXPECT(reader.send(shortApdu(0x90, 0x10, 0x80, 0x00, chunk)) == Bytes({0x90, 0x00}));
        EXPECT(!reader.session.ready());
        at += 200;
    }
    Bytes last(payload.begin() + at, payload.end());
    EXPECT(reader.send(shortApdu(0x80, 0x10, 0x80, 0x00, last, 0)) == Bytes({0x91, 0x00}));
    EXPECT(reader.session.take());
    EXPECT(reader.session.length() == payload.size());
    EXPECT(memcmp(reader.session.data(), payload.data(), payload.size()) == 0);
}

static void test_extended_length_request_is_accepted() {
    Reader reader;
    reader.select();
    Bytes payload = pattern(300);
    Bytes reply = reader.send(extendedApdu(0x80, 0x10, 0x00, 0x00, payload, true), nullptr);
    EXPECT(reply.empty());
    EXPECT(reader.session.take() && reader.session.length() == payload.size());
    EXPECT(memcmp(reader.session.data(), payload.data(), payload.size()) == 0);
}

static void test_oversized_chain_is_refused_and_wiped() {
    Reader reader;
    reader.select();
    Bytes chunk = pattern(250);
    uint16_t last = 0;
    for (size_t i = 0; i < FIDO_NFC_MAX_REQUEST / 250 + 2; i++) {
        last = reader.sw(reader.send(shortApdu(0x90, 0x10, 0x80, 0x00, chunk)));
        if (last != FIDO_NFC_SW_OK) break;
    }
    EXPECT(last == FIDO_NFC_SW_WRONG_LENGTH);
    EXPECT(!reader.session.busy());
    EXPECT(reader.session.length() == 0);
}

static void test_large_response_is_chained_with_get_response() {
    Reader reader;
    reader.select();
    reader.send(shortApdu(0x80, 0x10, 0x80, 0x00, {0x01, 0x02}, 0));
    reader.session.take();
    Bytes body = pattern(700);
    body[0] = 0x00;
    EXPECT(reader.session.complete(reader.session.generation(), body.data(), body.size()));
    Bytes poll = {0x80, 0x11, 0x00, 0x00, 0x00};
    Bytes collected;
    Bytes reply = reader.send(poll);
    int rounds = 0;
    while (reply.size() >= 2 && reader.sw(reply) >> 8 == 0x61) {
        collected.insert(collected.end(), reply.begin(), reply.end() - 2);
        size_t remaining = reader.sw(reply) & 0xFF;
        EXPECT(reply.size() - 2 == FIDO_NFC_CHUNK);
        (void)remaining;
        reply = reader.send(Bytes({0x00, 0xC0, 0x00, 0x00, 0x00}));
        rounds++;
    }
    EXPECT(reader.sw(reply) == FIDO_NFC_SW_OK);
    collected.insert(collected.end(), reply.begin(), reply.end() - 2);
    EXPECT(collected == body);
    EXPECT(rounds == 2);
    EXPECT(!reader.session.busy() && !reader.session.responseReady());
}

static void test_end_of_ctap_messages_deselects_the_applet() {
    Reader reader;
    reader.select();
    Bytes reply = reader.send(Bytes({0x80, 0x12, 0x01, 0x00, 0x00, 0x00, 0x00}));
    EXPECT(reply == Bytes({0x90, 0x00}));
    EXPECT(!reader.session.selected());
    EXPECT(reader.sw(reader.send(shortApdu(0x80, 0x10, 0x80, 0x00, {0x04}))) == FIDO_NFC_SW_CONDITIONS);
    EXPECT(reader.sw(reader.select()) == FIDO_NFC_SW_OK);
}

static void test_remaining_count_saturates_at_zero_for_256_or_more() {
    Reader reader;
    reader.select();
    reader.send(shortApdu(0x80, 0x10, 0x80, 0x00, {0x01}, 0));
    reader.session.take();
    Bytes body = pattern(1000);
    reader.session.complete(reader.session.generation(), body.data(), body.size());
    Bytes reply = reader.send(Bytes({0x80, 0x11, 0x00, 0x00}));
    EXPECT(reader.sw(reply) == 0x6100);
    reply = reader.send(Bytes({0x00, 0xC0, 0x00, 0x00, 0x10}));
    EXPECT(reply.size() == 16 + 2);
    EXPECT(reader.sw(reply) >> 8 == 0x61);
}

static void test_get_response_without_pending_data_is_refused() {
    Reader reader;
    reader.select();
    EXPECT(reader.sw(reader.send(Bytes({0x00, 0xC0, 0x00, 0x00, 0x00}))) == FIDO_NFC_SW_CONDITIONS);
}

static void test_reader_without_keepalive_support_waits_inline() {
    Reader reader;
    reader.select();
    size_t produced = 99;
    Bytes reply = reader.send(shortApdu(0x80, 0x10, 0x00, 0x00, {0x04}, 0), &produced);
    EXPECT(produced == 0 && reply.empty());
    EXPECT(reader.session.waitingInline());
    EXPECT(reader.session.take());
    Bytes answer = {0x00, 0x01};
    reader.session.complete(reader.session.generation(), answer.data(), answer.size());
    uint8_t out[FIDO_NFC_CHUNK + 16];
    size_t length = reader.session.takeInline(out, sizeof(out));
    EXPECT(length == 4 && out[0] == 0x00 && out[1] == 0x01 && out[2] == 0x90 && out[3] == 0x00);
    EXPECT(!reader.session.busy());
}

static void test_u2f_apdu_is_normalised_and_status_comes_from_the_authenticator() {
    Reader reader;
    reader.select();
    Bytes challenge = pattern(64);
    size_t produced = 99;
    reader.send(shortApdu(0x00, 0x01, 0x00, 0x00, challenge, 0), &produced);
    EXPECT(produced == 0);
    EXPECT(reader.session.take());
    EXPECT(reader.session.kind() == FIDO_NFC_U2F);
    const uint8_t *data = reader.session.data();
    EXPECT(reader.session.length() == 9 + 64);
    EXPECT(data[0] == 0 && data[1] == 0x01 && data[4] == 0 && data[5] == 0 && data[6] == 64);
    EXPECT(memcmp(data + 7, challenge.data(), 64) == 0);
    Bytes answer = {0x05, 0xAA, 0xBB, 0x69, 0x85};
    reader.session.complete(reader.session.generation(), answer.data(), answer.size());
    uint8_t out[64];
    size_t length = reader.session.takeInline(out, sizeof(out));
    EXPECT(length == 5 && out[0] == 0x05 && out[3] == 0x69 && out[4] == 0x85);
}

static void test_u2f_version_is_forwarded() {
    Reader reader;
    reader.select();
    size_t produced = 99;
    reader.send(Bytes({0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00}), &produced);
    EXPECT(produced == 0 && reader.session.take() && reader.session.kind() == FIDO_NFC_U2F);
}

static void test_reselect_cancels_work_in_flight() {
    Reader reader;
    reader.select();
    reader.send(shortApdu(0x80, 0x10, 0x80, 0x00, {0x04}, 0));
    reader.session.take();
    uint32_t stale = reader.session.generation();
    reader.select();
    EXPECT(reader.session.generation() != stale);
    Bytes answer = {0x00};
    EXPECT(!reader.session.complete(stale, answer.data(), answer.size()));
    EXPECT(!reader.session.current(stale));
    EXPECT(!reader.session.busy());
}

static void test_reset_wipes_buffers() {
    Reader reader;
    reader.select();
    Bytes secret = pattern(100);
    reader.send(shortApdu(0x80, 0x10, 0x80, 0x00, secret, 0));
    reader.session.take();
    reader.session.complete(reader.session.generation(), secret.data(), secret.size());
    reader.session.reset();
    bool clean = true;
    for (size_t i = 0; i < 100; i++) {
        if (requestStorage[i] != 0 || responseStorage[i] != 0) clean = false;
    }
    EXPECT(clean);
}

static void test_second_command_while_processing_is_busy() {
    Reader reader;
    reader.select();
    reader.send(shortApdu(0x80, 0x10, 0x80, 0x00, {0x04}, 0));
    reader.session.take();
    Bytes reply = reader.send(shortApdu(0x80, 0x10, 0x80, 0x00, {0x04}, 0));
    EXPECT(reader.sw(reply) == FIDO_NFC_SW_CONDITIONS);
    EXPECT(reader.session.processing());
}

static void test_unknown_instructions_are_refused() {
    Reader reader;
    reader.select();
    EXPECT(reader.sw(reader.send(Bytes({0x80, 0x55, 0x00, 0x00}))) == FIDO_NFC_SW_BAD_INS);
    EXPECT(reader.sw(reader.send(Bytes({0x44, 0x10, 0x00, 0x00}))) == FIDO_NFC_SW_BAD_CLA);
}

static void test_oversized_authenticator_answer_becomes_an_error() {
    Reader reader;
    reader.select();
    reader.send(shortApdu(0x80, 0x10, 0x80, 0x00, {0x04}, 0));
    reader.session.take();
    Bytes huge(FIDO_NFC_MAX_RESPONSE + 1, 0x11);
    reader.session.complete(reader.session.generation(), huge.data(), huge.size());
    Bytes reply = reader.send(Bytes({0x80, 0x11, 0x00, 0x00}));
    EXPECT(reply == Bytes({FIDO_NFC_CTAP_OTHER, 0x90, 0x00}));
}

static void test_arbiter_keeps_nfc_exclusive_with_other_transports() {
    TransportArbiter arbiter;
    EXPECT(arbiter.admit(FIDO_TRANSPORT_NFC, FIDO_TOUCH_OPERATION));
    EXPECT(!arbiter.admit(FIDO_TRANSPORT_USB, FIDO_TOUCH_OPERATION));
    EXPECT(arbiter.conflicted(FIDO_TRANSPORT_NFC));
    arbiter.finish(FIDO_TRANSPORT_NFC);
    EXPECT(arbiter.admit(FIDO_TRANSPORT_BLE, FIDO_TOUCH_OPERATION));
    EXPECT(!arbiter.admit(FIDO_TRANSPORT_NFC, FIDO_TOUCH_SELECTION));
    EXPECT(!arbiter.active(FIDO_TRANSPORT_NFC));
}

static Bytes linkSelect() {
    Bytes aid(NFC_LINK_AID, NFC_LINK_AID + sizeof(NFC_LINK_AID));
    return shortApdu(0x00, 0xA4, 0x04, 0x00, aid, 0);
}

struct LinkRig {
    uint8_t inStore[512];
    uint8_t outStore[512];
    NfcLinkChannel channel;
    LinkRig() : channel(inStore, outStore, sizeof(inStore)) {}
    Bytes send(const Bytes &apdu) {
        uint8_t out[NFC_LINK_CHUNK + 16];
        size_t length = channel.handle(apdu.data(), apdu.size(), out, sizeof(out));
        return Bytes(out, out + length);
    }
};

static void test_link_select_and_deselect() {
    LinkRig rig;
    EXPECT(rig.send(shortApdu(0x80, 0x21, 0, 0, Bytes(), 0)).empty());
    EXPECT(rig.send(linkSelect()) == Bytes({'P', 'L', 'K', '1', 0x90, 0x00}));
    EXPECT(rig.channel.selected());
    EXPECT(rig.send(shortApdu(0x00, 0xA4, 0x04, 0x00, Bytes({0xA0, 0, 0, 6, 0x47, 0x2F, 0, 1}), 0)).empty());
    EXPECT(!rig.channel.selected());
}

static void test_link_write_reaches_the_firmware() {
    LinkRig rig;
    rig.send(linkSelect());
    Bytes data = pattern(100);
    EXPECT(rig.send(shortApdu(0x80, NFC_LINK_INS_WRITE, 0, 0, data)) == Bytes({0x90, 0x00}));
    uint8_t got[200];
    EXPECT(rig.channel.receive(got, sizeof(got)) == 100);
    EXPECT(memcmp(got, data.data(), 100) == 0);
    EXPECT(rig.channel.receive(got, sizeof(got)) == 0);
}

static void test_link_write_refuses_when_full_and_bad_lengths() {
    LinkRig rig;
    rig.send(linkSelect());
    Bytes chunk = pattern(NFC_LINK_CHUNK);
    EXPECT(rig.send(shortApdu(0x80, NFC_LINK_INS_WRITE, 0, 0, chunk)) == Bytes({0x90, 0x00}));
    EXPECT(rig.send(shortApdu(0x80, NFC_LINK_INS_WRITE, 0, 0, chunk)) == Bytes({0x90, 0x00}));
    EXPECT(rig.send(shortApdu(0x80, NFC_LINK_INS_WRITE, 0, 0, chunk)) == Bytes({0x69, 0x85}));
    uint8_t got[NFC_LINK_CHUNK];
    EXPECT(rig.channel.receive(got, sizeof(got)) == sizeof(got));
    EXPECT(rig.send(shortApdu(0x80, NFC_LINK_INS_WRITE, 0, 0, chunk)) == Bytes({0x90, 0x00}));
    Bytes oversize = pattern(NFC_LINK_CHUNK + 1);
    EXPECT(rig.send(shortApdu(0x80, NFC_LINK_INS_WRITE, 0, 0, oversize)) == Bytes({0x67, 0x00}));
    EXPECT(rig.send(Bytes({0x80, NFC_LINK_INS_WRITE, 0, 0, 0})) == Bytes({0x67, 0x00}));
}

static void test_link_read_returns_pieces_with_a_more_flag() {
    LinkRig rig;
    rig.send(linkSelect());
    Bytes data = pattern(400);
    EXPECT(rig.channel.send(data.data(), data.size()) == 400);
    Bytes collected;
    int reads = 0;
    for (;;) {
        Bytes reply = rig.send(shortApdu(0x80, NFC_LINK_INS_READ, 0, 0, Bytes(), 0));
        EXPECT(reply.size() >= 3);
        EXPECT(reply[reply.size() - 2] == 0x90 && reply[reply.size() - 1] == 0x00);
        collected.insert(collected.end(), reply.begin() + 1, reply.end() - 2);
        reads++;
        if (reply[0] == 0) break;
        EXPECT(reads < 10);
    }
    EXPECT(reads == 2);
    EXPECT(collected == data);
    Bytes empty = rig.send(shortApdu(0x80, NFC_LINK_INS_READ, 0, 0, Bytes(), 0));
    EXPECT(empty == Bytes({0x00, 0x90, 0x00}));
}

static void test_link_send_is_bounded_by_the_ring() {
    LinkRig rig;
    Bytes data = pattern(600);
    EXPECT(rig.channel.send(data.data(), data.size()) == 512);
    EXPECT(rig.channel.send(data.data(), 1) == 0);
}

static void test_link_close_wipes_buffers_and_changes_generation() {
    LinkRig rig;
    rig.send(linkSelect());
    uint32_t before = rig.channel.generation();
    rig.send(shortApdu(0x80, NFC_LINK_INS_WRITE, 0, 0, pattern(10)));
    rig.channel.send(pattern(20).data(), 20);
    EXPECT(rig.send(shortApdu(0x80, NFC_LINK_INS_CLOSE, 0, 0, Bytes())) == Bytes({0x90, 0x00}));
    EXPECT(rig.channel.generation() != before);
    uint8_t got[64];
    EXPECT(rig.channel.receive(got, sizeof(got)) == 0);
    EXPECT(rig.send(shortApdu(0x80, NFC_LINK_INS_READ, 0, 0, Bytes(), 0)) == Bytes({0x00, 0x90, 0x00}));
    for (size_t i = 0; i < sizeof(rig.inStore); i++) EXPECT(rig.inStore[i] == 0 && rig.outStore[i] == 0);
}

static void test_link_clear_outbound_keeps_the_generation() {
    LinkRig rig;
    rig.send(linkSelect());
    uint32_t before = rig.channel.generation();
    rig.channel.send(pattern(20).data(), 20);
    rig.channel.clearOutbound();
    EXPECT(rig.channel.generation() == before);
    EXPECT(rig.send(shortApdu(0x80, NFC_LINK_INS_READ, 0, 0, Bytes(), 0)) == Bytes({0x00, 0x90, 0x00}));
}

static void test_link_unknown_commands_are_refused() {
    LinkRig rig;
    rig.send(linkSelect());
    EXPECT(rig.send(shortApdu(0x80, 0x7E, 0, 0, Bytes())) == Bytes({0x6D, 0x00}));
    EXPECT(rig.send(shortApdu(0x00, 0xB0, 0, 0, Bytes())) == Bytes({0x6D, 0x00}));
}

static void test_link_select_detection_is_exact() {
    Bytes ok = linkSelect();
    EXPECT(nfcLinkIsSelect(ok.data(), ok.size()));
    Bytes wrong = ok;
    wrong[5] = 0xA0;
    EXPECT(!nfcLinkIsSelect(wrong.data(), wrong.size()));
    Bytes truncated(ok.begin(), ok.begin() + 8);
    EXPECT(!nfcLinkIsSelect(truncated.data(), truncated.size()));
    EXPECT(!nfcLinkIsSelect(nullptr, 0));
}

int main() {
    RUN(test_select_answers_with_the_version_string);
    RUN(test_foreign_applet_is_refused_and_deselects);
    RUN(test_commands_before_select_are_refused);
    RUN(test_malformed_apdus_are_rejected);
    RUN(test_get_info_runs_through_keepalive_polling);
    RUN(test_command_chaining_reassembles_the_request);
    RUN(test_extended_length_request_is_accepted);
    RUN(test_oversized_chain_is_refused_and_wiped);
    RUN(test_large_response_is_chained_with_get_response);
    RUN(test_end_of_ctap_messages_deselects_the_applet);
    RUN(test_remaining_count_saturates_at_zero_for_256_or_more);
    RUN(test_get_response_without_pending_data_is_refused);
    RUN(test_reader_without_keepalive_support_waits_inline);
    RUN(test_u2f_apdu_is_normalised_and_status_comes_from_the_authenticator);
    RUN(test_u2f_version_is_forwarded);
    RUN(test_reselect_cancels_work_in_flight);
    RUN(test_reset_wipes_buffers);
    RUN(test_second_command_while_processing_is_busy);
    RUN(test_unknown_instructions_are_refused);
    RUN(test_oversized_authenticator_answer_becomes_an_error);
    RUN(test_arbiter_keeps_nfc_exclusive_with_other_transports);
    RUN(test_link_select_and_deselect);
    RUN(test_link_write_reaches_the_firmware);
    RUN(test_link_write_refuses_when_full_and_bad_lengths);
    RUN(test_link_read_returns_pieces_with_a_more_flag);
    RUN(test_link_send_is_bounded_by_the_ring);
    RUN(test_link_close_wipes_buffers_and_changes_generation);
    RUN(test_link_clear_outbound_keeps_the_generation);
    RUN(test_link_unknown_commands_are_refused);
    RUN(test_link_select_detection_is_exact);
    printf("%d passed, %d failed\n", passed, failed);
    return failed == 0 ? 0 : 1;
}
