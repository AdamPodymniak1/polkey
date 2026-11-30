#include "CtapBle.h"
#include "TransportArbiter.h"
#include "CtapTunnel.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

static int passed = 0;
static int failed = 0;
#define EXPECT(condition) do { if (condition) passed++; else { failed++; printf("    FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition); } } while (0)
#define RUN(test) do { int before = failed; test(); printf("[%s] %s\n", failed == before ? "PASS" : "FAIL", #test); } while (0)

typedef std::vector<uint8_t> Bytes;

static uint8_t storage[FIDO_BLE_MAX_MESSAGE];

static FidoBleResult put(FidoBleSession &session, const Bytes &fragment, uint32_t now = 0) {
    std::vector<uint8_t> exact(fragment);
    return session.write(exact.data(), exact.size(), now);
}

static std::vector<Bytes> split(uint8_t command, const Bytes &payload, size_t maxFragment) {
    FidoBleFragmenter fragmenter(command, payload.data(), payload.size(), maxFragment);
    std::vector<Bytes> out;
    uint8_t frame[FIDO_BLE_MAX_FRAGMENT];
    size_t size;
    while ((size = fragmenter.next(frame)) > 0) out.push_back(Bytes(frame, frame + size));
    return out;
}

static Bytes pattern(size_t length) {
    Bytes data(length);
    for (size_t i = 0; i < length; i++) data[i] = (uint8_t)(i * 7 + 3);
    return data;
}

static void test_fragments_follow_the_specification_example() {
    Bytes payload = pattern(40);
    std::vector<Bytes> frames = split(FIDO_BLE_CMD_PING, payload, 20);
    EXPECT(frames.size() == 3);
    EXPECT(frames[0].size() == 20 && frames[0][0] == 0x81 && frames[0][1] == 0 && frames[0][2] == 40);
    EXPECT(frames[1].size() == 20 && frames[1][0] == 0x00);
    EXPECT(frames[2].size() == 5 && frames[2][0] == 0x01);
}

static void test_every_size_survives_a_round_trip() {
    const size_t limits[] = {20, 23, 64, 244, 512};
    const size_t lengths[] = {0, 1, 16, 17, 18, 36, 37, 509, 510, 2600, 7609, FIDO_BLE_MAX_MESSAGE};
    bool allGood = true;
    for (size_t limit : limits) {
        for (size_t length : lengths) {
            Bytes payload = pattern(length);
            uint8_t command = length == 0 ? FIDO_BLE_CMD_PING : FIDO_BLE_CMD_MSG;
            FidoBleSession session(storage, sizeof(storage));
            std::vector<Bytes> frames = split(command, payload, limit);
            for (size_t i = 0; i < frames.size(); i++) {
                if (frames[i].size() > limit) allGood = false;
                FidoBleResult result = put(session, frames[i]);
                FidoBleAction expected = i + 1 == frames.size() ? FIDO_BLE_REQUEST_READY : FIDO_BLE_NOTHING;
                if (result.action != expected) allGood = false;
            }
            if (!session.waiting() || session.length() != length || session.command() != command) allGood = false;
            if (length > 0 && memcmp(session.data(), payload.data(), length) != 0) allGood = false;
        }
    }
    EXPECT(allGood);
}

static void test_sequence_numbers_wrap_after_127() {
    Bytes payload = pattern(17 + 19 * 200);
    FidoBleSession session(storage, sizeof(storage));
    std::vector<Bytes> frames = split(FIDO_BLE_CMD_MSG, payload, 20);
    EXPECT(frames.size() == 201 && frames[128][0] == 0x7F && frames[129][0] == 0x00);
    for (const Bytes &frame : frames) put(session, frame);
    EXPECT(session.waiting() && memcmp(session.data(), payload.data(), payload.size()) == 0);
}

static void test_malformed_requests_get_the_right_error() {
    FidoBleSession session(storage, 100);
    EXPECT(session.write(nullptr, 0, 0).error == FIDO_BLE_ERROR_INVALID_LEN);
    EXPECT(put(session, {0x83}).error == FIDO_BLE_ERROR_INVALID_LEN);
    EXPECT(put(session, {0x83, 0x00}).error == FIDO_BLE_ERROR_INVALID_LEN);
    EXPECT(put(session, {0x83, 0x00, 0x00}).error == FIDO_BLE_ERROR_INVALID_LEN);
    EXPECT(put(session, {0x83, 0x00, 101, 1}).error == FIDO_BLE_ERROR_INVALID_LEN);
    EXPECT(put(session, {0x83, 0x00, 1, 1, 2}).error == FIDO_BLE_ERROR_INVALID_LEN);
    EXPECT(put(session, {0x82, 0x00, 1, 1}).error == FIDO_BLE_ERROR_INVALID_CMD);
    EXPECT(put(session, {0xBF, 0x00, 1, 1}).error == FIDO_BLE_ERROR_INVALID_CMD);
    EXPECT(put(session, {0x90, 0x00, 1, 1}).error == FIDO_BLE_ERROR_INVALID_CMD);
    EXPECT(put(session, {0x00, 1}).error == FIDO_BLE_ERROR_INVALID_SEQ);
    EXPECT(put(session, {0x83, 0x00, 10, 1, 2}).action == FIDO_BLE_NOTHING);
    EXPECT(put(session, {0x01, 3}).error == FIDO_BLE_ERROR_INVALID_SEQ);
    EXPECT(put(session, {0x00, 3}).error == FIDO_BLE_ERROR_INVALID_SEQ);
    EXPECT(put(session, {0x83, 0x00, 4, 1}).action == FIDO_BLE_NOTHING);
    EXPECT(put(session, {0x00, 2, 3, 4, 5}).error == FIDO_BLE_ERROR_INVALID_LEN);
    EXPECT(put(session, {0x83, 0x00, 4, 1}).action == FIDO_BLE_NOTHING);
    EXPECT(put(session, {0x00}).error == FIDO_BLE_ERROR_INVALID_LEN);
    EXPECT(put(session, {0x83, 0x00, 4, 1}).action == FIDO_BLE_NOTHING);
    EXPECT(put(session, {0x83, 0x00, 1, 9}).error == FIDO_BLE_ERROR_INVALID_SEQ);
    EXPECT(put(session, {0x83, 0x00, 1, 9}).action == FIDO_BLE_REQUEST_READY);
}

static void test_a_busy_session_refuses_new_requests_and_accepts_cancel() {
    FidoBleSession session(storage, sizeof(storage));
    EXPECT(put(session, {0x83, 0x00, 1, 0x04}).action == FIDO_BLE_REQUEST_READY);
    EXPECT(put(session, {0x83, 0x00, 1, 0x07}).error == FIDO_BLE_ERROR_BUSY);
    EXPECT(put(session, {0x00, 1}).error == FIDO_BLE_ERROR_BUSY);
    EXPECT(session.data()[0] == 0x04 && session.take() && !session.take());
    EXPECT(put(session, {0x83, 0x00, 1, 0x07}).error == FIDO_BLE_ERROR_BUSY);
    EXPECT(session.data()[0] == 0x04 && !session.cancelled());
    EXPECT(put(session, {0xBE, 0x00, 0x01}).error == FIDO_BLE_ERROR_INVALID_LEN && !session.cancelled());
    EXPECT(put(session, {0xBE, 0x00, 0x00}).action == FIDO_BLE_CANCEL_SEEN && session.cancelled());
    session.finish();
    EXPECT(!session.busy() && !session.cancelled());
    EXPECT(put(session, {0xBE, 0x00, 0x00}).action == FIDO_BLE_NOTHING && !session.cancelled());
    EXPECT(put(session, {0x83, 0x00, 4, 1}).action == FIDO_BLE_NOTHING);
    EXPECT(put(session, {0xBE, 0x00, 0x00}).action == FIDO_BLE_NOTHING);
    EXPECT(put(session, {0x00, 2}).error == FIDO_BLE_ERROR_INVALID_SEQ);
}

static void test_partial_requests_expire() {
    FidoBleSession session(storage, sizeof(storage));
    put(session, {0x83, 0x00, 4, 1}, 1000);
    EXPECT(!session.expirePartial(1000 + FIDO_BLE_FRAGMENT_TIMEOUT_MS - 1));
    put(session, {0x00, 2}, 2000);
    EXPECT(!session.expirePartial(1000 + FIDO_BLE_FRAGMENT_TIMEOUT_MS));
    EXPECT(session.expirePartial(2000 + FIDO_BLE_FRAGMENT_TIMEOUT_MS));
    EXPECT(!session.expirePartial(99999));
    put(session, {0x83, 0x00, 1, 1}, 0xFFFFFF00u);
    EXPECT(!session.expirePartial(0xFFFFFF00u + 100000u));
    session.reset();
    put(session, {0x83, 0x00, 4, 1}, 0xFFFFFF00u);
    EXPECT(!session.expirePartial(0x00000010u));
}

static void test_finishing_wipes_the_request() {
    FidoBleSession session(storage, sizeof(storage));
    put(session, {0x83, 0x00, 3, 0xAA, 0xBB, 0xCC});
    session.take();
    session.finish();
    EXPECT(storage[0] == 0 && storage[1] == 0 && storage[2] == 0);
}

static void test_random_writes_never_break_the_session() {
    srand(1);
    uint8_t small[64];
    FidoBleSession session(small, sizeof(small));
    bool consistent = true;
    for (int i = 0; i < 400000; i++) {
        Bytes fragment(1 + rand() % 40);
        for (uint8_t &byte : fragment) byte = (uint8_t)rand();
        int shape = rand() % 4;
        if (shape == 0) {
            fragment[0] = (rand() % 2) ? FIDO_BLE_CMD_MSG : FIDO_BLE_CMD_PING;
            if (fragment.size() >= 3) {
                fragment[1] = 0;
                fragment[2] = (uint8_t)(rand() % 70);
            }
        } else if (shape == 1) {
            fragment[0] = (uint8_t)(rand() % 3);
        }
        put(session, fragment, i);
        if (session.length() > sizeof(small)) consistent = false;
        if (session.waiting() && rand() % 2) session.take();
        if (session.busy() && rand() % 3 == 0) session.finish();
        if (rand() % 97 == 0) session.reset();
    }
    EXPECT(consistent);
}

static void test_fragment_size_follows_the_mtu() {
    EXPECT(fidoBleFragmentSize(0) == 20 && fidoBleFragmentSize(23) == 20 && fidoBleFragmentSize(24) == 21);
    EXPECT(fidoBleFragmentSize(247) == 244 && fidoBleFragmentSize(515) == 512 && fidoBleFragmentSize(527) == 512);
}

static void test_exactly_one_supported_revision_is_accepted() {
    uint8_t chosen = 0;
    const uint8_t fido2[] = {0x20};
    const uint8_t u2f[] = {0x40, 0x00};
    const uint8_t both[] = {0x60};
    const uint8_t old[] = {0x80};
    const uint8_t none[] = {0x00};
    const uint8_t extra[] = {0x20, 0x01};
    EXPECT(fidoBleChooseRevision(fido2, 1, chosen) && chosen == 0x20);
    EXPECT(fidoBleChooseRevision(u2f, 2, chosen) && chosen == 0x40);
    EXPECT(!fidoBleChooseRevision(both, 1, chosen));
    EXPECT(!fidoBleChooseRevision(old, 1, chosen));
    EXPECT(!fidoBleChooseRevision(none, 1, chosen));
    EXPECT(!fidoBleChooseRevision(extra, 2, chosen));
    EXPECT(!fidoBleChooseRevision(fido2, 0, chosen));
}

static void test_u2f_and_ctap2_are_told_apart() {
    const uint8_t apdu[] = {0x00, 0x03, 0x00, 0x00};
    const uint8_t ctap[] = {0x04};
    EXPECT(fidoBleCarriesU2f(0, apdu, 4) && !fidoBleCarriesU2f(0, ctap, 1));
    EXPECT(fidoBleCarriesU2f(0x20, apdu, 4) && !fidoBleCarriesU2f(0x20, ctap, 1));
    EXPECT(fidoBleCarriesU2f(0x40, ctap, 1));
}

static FidoTouchClass classify(const Bytes &request) {
    std::vector<uint8_t> exact(request);
    return fidoClassifyCtap2(exact.data(), exact.size());
}

static void test_requests_are_classified_by_their_use_of_touch() {
    EXPECT(classify({0x04}) == FIDO_TOUCH_NONE && classify({0x08}) == FIDO_TOUCH_NONE);
    EXPECT(classify({0x01}) == FIDO_TOUCH_OPERATION && classify({0x07}) == FIDO_TOUCH_OPERATION);
    EXPECT(classify({0x0B}) == FIDO_TOUCH_SELECTION && classify({0x0C}) == FIDO_TOUCH_OPERATION);
    EXPECT(classify({0x02}) == FIDO_TOUCH_OPERATION);
    EXPECT(classify({0x02, 0xA1, 0x05, 0xA1, 0x62, 'u', 'p', 0xF4}) == FIDO_TOUCH_NONE);
    EXPECT(classify({0x02, 0xA1, 0x05, 0xA1, 0x62, 'u', 'p', 0xF5}) == FIDO_TOUCH_OPERATION);
    EXPECT(classify({0x02, 0xA2, 0x01, 0x61, 'a', 0x05, 0xA2, 0x62, 'u', 'v', 0xF4, 0x62, 'u', 'p', 0xF4}) == FIDO_TOUCH_NONE);
    EXPECT(classify({0x06, 0xA2, 0x01, 0x01, 0x02, 0x06}) == FIDO_TOUCH_OPERATION);
    EXPECT(classify({0x06, 0xA2, 0x01, 0x01, 0x02, 0x01}) == FIDO_TOUCH_NONE);
    const uint8_t registration[] = {0x00, 0x01, 0x00, 0x00};
    const uint8_t sign[] = {0x00, 0x02, 0x03, 0x00};
    const uint8_t check[] = {0x00, 0x02, 0x07, 0x00};
    const uint8_t version[] = {0x00, 0x03, 0x00, 0x00};
    EXPECT(fidoClassifyU2f(registration, 4) == FIDO_TOUCH_OPERATION && fidoClassifyU2f(sign, 4) == FIDO_TOUCH_OPERATION);
    EXPECT(fidoClassifyU2f(check, 4) == FIDO_TOUCH_NONE && fidoClassifyU2f(version, 4) == FIDO_TOUCH_NONE);
    srand(2);
    for (int i = 0; i < 200000; i++) {
        Bytes request(1 + rand() % 24);
        for (uint8_t &byte : request) byte = (uint8_t)rand();
        if (rand() % 2) request[0] = (rand() % 2) ? 0x02 : 0x06;
        classify(request);
    }
    EXPECT(true);
}

static void test_only_one_transport_is_served() {
    TransportArbiter arbiter;
    EXPECT(arbiter.admit(FIDO_TRANSPORT_USB, FIDO_TOUCH_OPERATION));
    EXPECT(arbiter.admit(FIDO_TRANSPORT_USB, FIDO_TOUCH_NONE));
    EXPECT(!arbiter.admit(FIDO_TRANSPORT_BLE, FIDO_TOUCH_NONE) && !arbiter.conflicted(FIDO_TRANSPORT_USB));
    EXPECT(!arbiter.admit(FIDO_TRANSPORT_BLE, FIDO_TOUCH_OPERATION) && arbiter.conflicted(FIDO_TRANSPORT_USB));
    EXPECT(!arbiter.active(FIDO_TRANSPORT_BLE) && !arbiter.conflicted(FIDO_TRANSPORT_BLE));
    arbiter.finish(FIDO_TRANSPORT_USB);
    EXPECT(!arbiter.conflicted(FIDO_TRANSPORT_USB) && arbiter.admit(FIDO_TRANSPORT_BLE, FIDO_TOUCH_NONE));
    EXPECT(!arbiter.admit(FIDO_TRANSPORT_USB, FIDO_TOUCH_OPERATION) && !arbiter.conflicted(FIDO_TRANSPORT_BLE));
}

static void test_two_selections_do_not_cancel_each_other() {
    TransportArbiter arbiter;
    arbiter.admit(FIDO_TRANSPORT_BLE, FIDO_TOUCH_SELECTION);
    EXPECT(!arbiter.admit(FIDO_TRANSPORT_USB, FIDO_TOUCH_SELECTION) && !arbiter.conflicted(FIDO_TRANSPORT_BLE));
    EXPECT(!arbiter.admit(FIDO_TRANSPORT_USB, FIDO_TOUCH_OPERATION) && arbiter.conflicted(FIDO_TRANSPORT_BLE));
}

static void test_the_tunnel_is_a_third_transport() {
    TransportArbiter arbiter;
    EXPECT(arbiter.admit(FIDO_TRANSPORT_TUNNEL, FIDO_TOUCH_OPERATION));
    EXPECT(!arbiter.admit(FIDO_TRANSPORT_USB, FIDO_TOUCH_NONE) && !arbiter.conflicted(FIDO_TRANSPORT_TUNNEL));
    EXPECT(!arbiter.admit(FIDO_TRANSPORT_BLE, FIDO_TOUCH_OPERATION) && arbiter.conflicted(FIDO_TRANSPORT_TUNNEL));
    arbiter.finish(FIDO_TRANSPORT_TUNNEL);
    EXPECT(arbiter.admit(FIDO_TRANSPORT_USB, FIDO_TOUCH_OPERATION));
    EXPECT(!arbiter.admit(FIDO_TRANSPORT_TUNNEL, FIDO_TOUCH_OPERATION) && arbiter.conflicted(FIDO_TRANSPORT_USB));
    EXPECT(!arbiter.active(FIDO_TRANSPORT_TUNNEL));
}

static CtapTunnelVerdict verdict(const Bytes &request) {
    std::vector<uint8_t> exact(request);
    return ctapTunnelCheck(exact.data(), exact.size());
}

static void test_the_tunnel_passes_only_sign_in_commands() {
    EXPECT(ctapTunnelCheck(nullptr, 0) == CTAP_TUNNEL_BAD_REQUEST);
    EXPECT(verdict({0x04}) == CTAP_TUNNEL_OK && verdict({0x08}) == CTAP_TUNNEL_OK && verdict({0x0B}) == CTAP_TUNNEL_OK);
    EXPECT(verdict({0x04, 0xA0}) == CTAP_TUNNEL_BAD_REQUEST);
    EXPECT(verdict({0x01}) == CTAP_TUNNEL_BAD_REQUEST && verdict({0x01, 0xA0}) == CTAP_TUNNEL_OK);
    EXPECT(verdict({0x02, 0xA0}) == CTAP_TUNNEL_OK);
    for (uint8_t sub : {1, 2, 5, 6, 7, 9}) EXPECT(verdict({0x06, 0xA2, 0x01, 0x01, 0x02, sub}) == CTAP_TUNNEL_OK);
    for (uint8_t sub : {0, 3, 4, 8, 10}) EXPECT(verdict({0x06, 0xA2, 0x01, 0x01, 0x02, sub}) == CTAP_TUNNEL_NOT_ALLOWED);
    EXPECT(verdict({0x06}) == CTAP_TUNNEL_NOT_ALLOWED);
    for (uint64_t sub = 0; sub < 64; sub++) {
        EXPECT(ctapTunnelPinSubcommandAllowed(sub) == (sub == 1 || sub == 2 || sub == 5 || sub == 6 || sub == 7 || sub == 9));
    }
    EXPECT(!ctapTunnelPinSubcommandAllowed(0x100000001ull) && !ctapTunnelPinSubcommandAllowed(~0ull));
    for (uint8_t command : {0x07, 0x09, 0x0A, 0x0C, 0x0D, 0x40, 0x41, 0x00, 0xFF}) {
        EXPECT(verdict({command, 0xA0}) == CTAP_TUNNEL_NOT_ALLOWED);
    }
    Bytes large(CTAP_TUNNEL_MAX_REQUEST, 0);
    large[0] = 0x01;
    EXPECT(verdict(large) == CTAP_TUNNEL_OK);
    large.push_back(0);
    EXPECT(verdict(large) == CTAP_TUNNEL_TOO_LARGE);
    srand(3);
    for (int i = 0; i < 200000; i++) {
        Bytes request(1 + rand() % 24);
        for (uint8_t &byte : request) byte = (uint8_t)rand();
        if (rand() % 2) request[0] = 0x06;
        CtapTunnelVerdict result = verdict(request);
        if (result == CTAP_TUNNEL_OK) {
            uint8_t command = request[0];
            EXPECT(command == 1 || command == 2 || command == 4 || command == 6 || command == 8 || command == 0x0B);
        }
    }
}

static void test_the_tunnel_holds_one_request_until_it_is_released() {
    CtapTunnelSlot slot;
    uint8_t first[2] = {0x01, 0xA0};
    CtapTunnelRequest request;
    request.id = 7;
    request.epoch = 3;
    request.data = first;
    request.length = sizeof(first);
    CtapTunnelRequest out;
    EXPECT(!slot.occupied() && !slot.take(out) && !slot.cancel(7) && slot.cancelled(3));
    EXPECT(slot.submit(request));
    EXPECT(slot.occupied() && !slot.submit(request));
    EXPECT(slot.take(out) && out.id == 7 && out.data == first && out.length == 2);
    EXPECT(!slot.take(out) && !slot.cancelled(3) && slot.cancelled(4));
    EXPECT(!slot.cancel(8) && !slot.cancelled(3));
    EXPECT(slot.cancel(7) && slot.cancelled(3));
    slot.release();
    EXPECT(!slot.occupied() && slot.current().data == nullptr);
    EXPECT(slot.submit(request) && !slot.cancelled(3));
    EXPECT(slot.cancel(7) && slot.take(out) && slot.cancelled(3));
}

int main() {
    RUN(test_fragments_follow_the_specification_example);
    RUN(test_every_size_survives_a_round_trip);
    RUN(test_sequence_numbers_wrap_after_127);
    RUN(test_malformed_requests_get_the_right_error);
    RUN(test_a_busy_session_refuses_new_requests_and_accepts_cancel);
    RUN(test_partial_requests_expire);
    RUN(test_finishing_wipes_the_request);
    RUN(test_random_writes_never_break_the_session);
    RUN(test_fragment_size_follows_the_mtu);
    RUN(test_exactly_one_supported_revision_is_accepted);
    RUN(test_u2f_and_ctap2_are_told_apart);
    RUN(test_requests_are_classified_by_their_use_of_touch);
    RUN(test_only_one_transport_is_served);
    RUN(test_two_selections_do_not_cancel_each_other);
    RUN(test_the_tunnel_is_a_third_transport);
    RUN(test_the_tunnel_passes_only_sign_in_commands);
    RUN(test_the_tunnel_holds_one_request_until_it_is_released);
    printf("%d assertions passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
