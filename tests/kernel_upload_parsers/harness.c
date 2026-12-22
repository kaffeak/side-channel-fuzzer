/* Compile real parsers and an extracted production callback in separate TUs.
 * Only owned host buffers are used; no kernel, PMU or test-case code executes.
 */
#include "compat.h"
#include "test_case_parser.h"
#include "input_parser.h"
#include "sandbox_manager.h"
#include "code_loader.h"
#include "shortcuts.h"
#include "attempt_upload.h"

_Static_assert(sizeof(void *) == 8 && sizeof(uint64_t) == 8, "64-bit host required");

#define MAX_FILE (512 * 1024)
#define MAX_LIVE (2 * 1024 * 1024)
#define MAX_BLOCKS 128
#define MAX_CALLS 4096

static struct { void *pointer; size_t size; } blocks[MAX_BLOCKS];
static size_t live_bytes, total_attempts, calls;
static bool use_inputs, use_store, last_finished;
static ssize_t last_parser_ret;
static size_t sandbox_calls, code_calls, parser_calls;
static size_t upload_id;
static bool ready_before_call, ready_at_parser_entry;
static bool last_parser_called, inputs_at_parser_entry;
static int next_at_parser_entry;
static int sandbox_result, code_result, last_sandbox_ret, last_code_ret;
static int trace_result;
static bool reset_root_preserved;

/* Storage for the actual callback's globals, with the production initial values. */
bool tc_ready = false;
bool inputs_ready = false;
bool unfinished_call = false;
int next_measurement_id = -1;
measurement_t *measurements;
static measurement_t owned_measurements[64];
static size_t trace_calls;
long uarch_reset_rounds;
static actor_data_t owned_actor_data;
static actor_code_t owned_actor_code;
static sandbox_t owned_sandbox;
sandbox_t *sandbox;
uint8_t *loaded_test_case_entry;

uint64_t host_tc_cursor(void);
uint64_t host_input_cursor(void);
bool host_tc_idle(void);
bool host_input_idle(void);
ssize_t host_test_case_store(char *buf, loff_t pos, size_t count);
ssize_t host_inputs_store(char *buf, loff_t pos, size_t count);
ssize_t host_trace_show(char *buf);
ssize_t host_inputs_show(char *buf);
ssize_t host_print_data_base_show(char *buf);
ssize_t host_print_code_base_show(char *buf);
ssize_t host_test_case_bin_read(char *buf);
ssize_t host_warmups_store(void);
bool host_callback_lock_held(void);
ssize_t __real_parse_test_case_buffer(const char *buf, size_t count, bool *finished);
ssize_t __real_parse_input_buffer(const char *buf, size_t count, bool *finished);

static void observe_parser_entry(void)
{
    if (use_store && !host_callback_lock_held()) abort();
    parser_calls++;
    last_parser_called = true;
    ready_at_parser_entry = use_inputs ? inputs_ready : tc_ready;
    inputs_at_parser_entry = inputs_ready;
    next_at_parser_entry = next_measurement_id;
}

/* GNU ld wrapping observes the real parsers without changing returns or flags. */
ssize_t __wrap_parse_test_case_buffer(const char *buf, size_t count, bool *finished)
{
    observe_parser_entry();
    last_parser_ret = __real_parse_test_case_buffer(buf, count, finished);
    last_finished = *finished;
    return last_parser_ret;
}

ssize_t __wrap_parse_input_buffer(const char *buf, size_t count, bool *finished)
{
    observe_parser_entry();
    last_parser_ret = __real_parse_input_buffer(buf, count, finished);
    last_finished = *finished;
    return last_parser_ret;
}

/* Counted return-value stubs only: no sandbox allocation or test-case code loading. */
int allocate_sandbox(void)
{
    if (!host_callback_lock_held()) abort();
    sandbox_calls++;
    last_sandbox_ret = sandbox_result;
    return last_sandbox_ret;
}

int load_sandbox_code(void)
{
    if (!host_callback_lock_held()) abort();
    code_calls++;
    last_code_ret = code_result;
    return last_code_ret;
}

static void fatal(const char *message)
{
    fprintf(stderr, "harness: %s\n", message);
    exit(64);
}

void *host_allocate(size_t size, bool zero)
{
    total_attempts++;
    if (!size || size > MAX_LIVE || live_bytes > MAX_LIVE - size)
        fatal("allocation bound exceeded (not an injected parser failure)");
    for (size_t i = 0; i < MAX_BLOCKS; i++) {
        if (blocks[i].pointer)
            continue;
        void *pointer = zero ? calloc(1, size) : malloc(size);
        if (!pointer)
            fatal("unexpected host allocation failure");
        blocks[i].pointer = pointer;
        blocks[i].size = size;
        live_bytes += size;
        return pointer;
    }
    fatal("allocation registry bound exceeded");
    return NULL;
}

void host_free(void *pointer)
{
    if (!pointer)
        return;
    for (size_t i = 0; i < MAX_BLOCKS; i++) {
        if (blocks[i].pointer != pointer)
            continue;
        live_bytes -= blocks[i].size;
        blocks[i].pointer = NULL;
        free(pointer);
        return;
    }
    fatal("free of untracked/freed pointer");
}

static size_t allocation_size(void *pointer)
{
    for (size_t i = 0; i < MAX_BLOCKS; i++)
        if (pointer && blocks[i].pointer == pointer)
            return blocks[i].size;
    return 0;
}

static bool tracked_range(void *base, size_t offset, size_t length)
{
    size_t size = allocation_size(base);
    return size > 0 && offset <= size && length <= size - offset;
}

static bool tracked(void *pointer, size_t minimum)
{
    return tracked_range(pointer, 0, minimum);
}

bool host_parser_roots_only(void)
{
    return tracked(test_case, sizeof(*test_case)) && tracked(inputs, sizeof(*inputs)) &&
        live_bytes == allocation_size(test_case) + allocation_size(inputs);
}

static uint64_t hash_bytes(uint64_t hash, const void *pointer, size_t size)
{
    const unsigned char *bytes = pointer;
    for (size_t i = 0; i < size; i++) {
        hash ^= bytes[i];
        hash *= 1099511628211ULL;
    }
    return hash;
}

static void emit(const char *event, size_t requested, ssize_t ret)
{
    bool completed = use_inputs ? input_parsing_completed() : tc_parsing_completed();
    uint64_t cursor_ = use_inputs ? host_input_cursor() : host_tc_cursor();
    printf("{\"event\":\"%s\",\"requested\":%zu,\"ret\":%zd,"
           "\"finished\":%s,\"not_receiving\":%s,\"receiving\":%s,\"cursor\":%llu,"
           "\"n_actors\":%zu,\"n_inputs\":%zu,\"allocation_attempts\":%zu,"
           "\"live_bytes\":%zu,\"consumed\":",
           event, requested, ret, last_finished ? "true" : "false",
           completed ? "true" : "false", completed ? "false" : "true", cursor_,
           n_actors, n_inputs, total_attempts, live_bytes);
    if (ret >= 0) printf("%zd", ret); else printf("null");
    printf(",\"parser_ret\":");
    if (last_parser_called) printf("%zd", last_parser_ret); else printf("null");
    printf(",\"parser_calls\":%zu,\"callback_ret\":", parser_calls);
    if (use_store && !strcmp(event, "feed")) printf("%zd", ret); else printf("null");
    printf(",\"tc_ready\":%s,\"inputs_ready\":%s,\"format\":\"%s\","
           "\"sandbox_calls\":%zu,\"code_calls\":%zu,\"trace_calls\":%zu,"
           "\"next_measurement_id\":%d,\"upload_id\":%zu,\"ready_before_call\":%s,"
           "\"ready_at_parser_entry\":",
           tc_ready ? "true" : "false", inputs_ready ? "true" : "false",
           use_inputs ? "rdbf" : "rcbf", sandbox_calls, code_calls, trace_calls, next_measurement_id,
           upload_id, ready_before_call ? "true" : "false");
    if (use_store && last_parser_called)
        printf("%s", ready_at_parser_entry ? "true" : "false");
    else
        printf("null");
    printf(",\"sandbox_ret\":");
    if (sandbox_calls) printf("%d", last_sandbox_ret); else printf("null");
    printf(",\"code_ret\":");
    if (code_calls) printf("%d", last_code_ret); else printf("null");
    printf(",\"inputs_at_parser_entry\":");
    if (last_parser_called) printf("%s", inputs_at_parser_entry ? "true" : "false");
    else printf("null");
    printf(",\"next_at_parser_entry\":");
    if (last_parser_called) printf("%d", next_at_parser_entry); else printf("null");
    printf(",\"metadata_allocation_bytes\":");
    if (!use_inputs && tracked(test_case, sizeof(*test_case)))
        printf("%zu", allocation_size(test_case->metadata));
    else
        printf("null");
    printf(",\"hash\":");
    uint64_t hash = 14695981039346656037ULL;
    bool have_hash = false;
    if (last_parser_ret >= 0 && last_finished && use_inputs && tracked(inputs, sizeof(*inputs)) &&
        tracked(inputs->data, inputs->data_size) && inputs->data_size <= MAX_FILE) {
        hash = hash_bytes(hash, inputs->data, inputs->data_size);
        have_hash = true;
    } else if (last_parser_ret >= 0 && last_finished && !use_inputs &&
               tracked(test_case, sizeof(*test_case)) && n_actors > 0 && n_actors <= 4 &&
               tracked(test_case->metadata, n_actors * sizeof(*test_case->metadata)) &&
               tracked(test_case->sections, n_actors * sizeof(*test_case->sections))) {
        have_hash = true;
        for (size_t i = 0; i < n_actors; i++) {
            size_t size = test_case->metadata[i].size;
            size_t offset = i * sizeof(*test_case->sections) + offsetof(tc_section_t, code);
            /* code is inline in the sections allocation, not a separately allocated pointer. */
            if (size > sizeof(test_case->sections[i].code) ||
                !tracked_range(test_case->sections, offset, size)) {
                have_hash = false;
                break;
            }
            hash = hash_bytes(hash, (unsigned char *)test_case->sections + offset, size);
        }
    }
    if (have_hash) printf("\"%016llx\"", hash); else printf("null");
    if (!strcmp(event, "reset") || !strcmp(event, "final_reset"))
        printf(",\"idle_valid\":%s,\"root_preserved\":%s,\"root_bytes\":%zu",
               (use_inputs ? host_input_idle() : host_tc_idle()) ? "true" : "false",
               reset_root_preserved ? "true" : "false",
               allocation_size(use_inputs ? (void *)inputs : (void *)test_case));
    puts("}");
    fflush(stdout); /* Preserve preceding observations if the next call trips ASan. */
}

static ssize_t feed(const char *source, size_t count, size_t pos)
{
    if (++calls > MAX_CALLS)
        fatal("parser call bound exceeded");
    /* kernfs also supplies a terminating NUL, not a padded 16-byte header. */
    char *buffer = malloc(count + 1);
    if (!buffer) fatal("callback buffer allocation failed");
    memcpy(buffer, source, count);
    buffer[count] = '\0';
    bool finished = false;
    last_parser_called = false;
    last_finished = false;
    ssize_t ret;
    if (use_store) {
        size_t previous_calls = parser_calls;
        ready_before_call = use_inputs ? inputs_ready : tc_ready;
        ret = use_inputs ? host_inputs_store(buffer, pos, count) : host_test_case_store(buffer, pos, count);
        if (parser_calls != previous_calls + 1 &&
            !(use_inputs && parser_calls == previous_calls && ret < 0))
            fatal("unexpected production parser call count");
    } else {
        ret = use_inputs ? parse_input_buffer(buffer, count, &finished)
                         : parse_test_case_buffer(buffer, count, &finished);
    }
    emit("feed", count, ret);
    free(buffer);
    return ret;
}

static size_t bounded_number(const char *text, size_t maximum)
{
    if (!*text) fatal("empty number");
    for (const char *p = text; *p; p++)
        if (*p < '0' || *p > '9') fatal("expected unsigned decimal number");
    errno = 0;
    char *end;
    unsigned long long value = strtoull(text, &end, 10);
    if (errno || *end || !value || value > maximum) fatal("number outside bounds");
    return (size_t)value;
}

static size_t read_fixture(const char *path, char *data)
{
    FILE *file = fopen(path, "rb");
    if (!file) fatal("cannot open owned fixture");
    size_t length = fread(data, 1, MAX_FILE, file);
    if (ferror(file) || fgetc(file) != EOF) fatal("fixture bound exceeded/read failure");
    fclose(file);
    return length;
}

static void seed_measurements(void)
{
    if (n_inputs > 64) fatal("measurement fixture bound exceeded");
    for (size_t i = 0; i < n_inputs; i++) {
        /* Twenty-digit values force pagination; small fixtures have readable results. */
        uint64_t value = n_inputs >= 33 ? ~0ULL - i : i + 1;
        owned_measurements[i].htrace[0] = value;
        for (size_t j = 0; j < NUM_PFC; j++)
            owned_measurements[i].pfc_reading[j] = value;
    }
}

/* Return-value stub only; neither successful execution nor CPU recovery is modeled. */
int trace_test_case(void)
{
    if (!host_callback_lock_held()) abort();
    trace_calls++;
    seed_measurements();
    return trace_result;
}

static ssize_t observe_trace(size_t page)
{
    char buffer[PAGE_SIZE], before[PAGE_SIZE];
    memset(buffer, 0xA5, sizeof(buffer));
    memcpy(before, buffer, sizeof(buffer));
    int previous_id = next_measurement_id;
    bool previous_unfinished = unfinished_call;
    ssize_t ret = host_trace_show(buffer);
    if (ret >= (ssize_t)sizeof(buffer)) fatal("trace output exceeds owned buffer");
    printf("{\"event\":\"trace\",\"page\":%zu,\"ret\":%zd,\"trace_calls\":%zu,"
           "\"tc_ready\":%s,\"inputs_ready\":%s,\"unfinished_before\":%s,"
           "\"unfinished_after\":%s,\"next_before\":%d,\"next_after\":%d,"
           "\"buffer_unchanged\":%s,\"tc_completed\":%s,\"inputs_completed\":%s,"
           "\"output_hex\":\"",
           page, ret, trace_calls, tc_ready ? "true" : "false",
           inputs_ready ? "true" : "false", previous_unfinished ? "true" : "false",
           unfinished_call ? "true" : "false", previous_id, next_measurement_id,
           memcmp(buffer, before, sizeof(buffer)) == 0 ? "true" : "false",
           tc_parsing_completed() ? "true" : "false",
           input_parsing_completed() ? "true" : "false");
    /* Negative returns expose no buffer contents, even if a defective callback wrote them. */
    for (ssize_t i = 0; i < ret; i++) printf("%02x", (unsigned char)buffer[i]);
    puts("\"}");
    fflush(stdout);
    return ret;
}

static bool boolean_argument(const char *text)
{
    if (strcmp(text, "0") && strcmp(text, "1")) fatal("expected 0 or 1");
    return !strcmp(text, "1");
}

static int trace_scenario(int argc, char **argv)
{
    if (argc != 6 || (strcmp(argv[5], "execute") && strcmp(argv[5], "pending") &&
                      strcmp(argv[5], "paginate") && strcmp(argv[5], "error")))
        fatal("usage: harness trace TC_READY INPUTS_READY UNFINISHED execute|pending|paginate|error");
    bool selected_tc = boolean_argument(argv[2]);
    bool selected_inputs = boolean_argument(argv[3]);
    unfinished_call = boolean_argument(argv[4]);
    bool paginate = !strcmp(argv[5], "paginate");
    trace_result = !strcmp(argv[5], "error") ? -EIO : 0;
    if (init_test_case_parser() || init_input_parser()) fatal("parser initialization failed");
    tc_ready = paginate ? true : selected_tc;
    inputs_ready = paginate ? true : selected_inputs;
    n_inputs = paginate ? 64 : 2;
    measurements = owned_measurements;
    seed_measurements();
    next_measurement_id = !strcmp(argv[5], "pending") ? 1 : -1;
    observe_trace(0);
    if (paginate) {
        /* Explicit synthetic invalidation between real callback calls, not an upload model. */
        tc_ready = selected_tc;
        inputs_ready = selected_inputs;
        observe_trace(1);
    }
    free_input_parser();
    free_test_case_parser();
    printf("{\"event\":\"teardown\",\"live_bytes\":%zu}\n", live_bytes);
    return live_bytes ? 66 : 0;
}

static void upload_fixture(const char *path, bool input, bool incomplete)
{
    char data[MAX_FILE];
    size_t length = read_fixture(path, data);
    if (length < 16) fatal("preparation fixture lacks a header");
    size_t remaining = incomplete ? length - 8 : length;
    size_t offset = 0;
    use_inputs = input;
    use_store = true;
    while (remaining) {
        size_t requested = remaining < PAGE_SIZE ? remaining : PAGE_SIZE;
        ssize_t ret = feed(data + offset, requested, offset);
        if (ret < 0) break; /* Retained in JSON; the scenario can test subsequent trace rejection. */
        if (!ret || (size_t)ret > requested) fatal("invalid upload consumption");
        offset += (size_t)ret;
        remaining -= (size_t)ret;
    }
    upload_id++;
}

static void admission_record(const char *operation, ssize_t ret, bool unchanged)
{
    printf("{\"event\":\"admission\",\"operation\":\"%s\",\"ret\":%zd,"
           "\"buffer_unchanged\":%s,\"unfinished\":%s,\"tc_ready\":%s,\"inputs_ready\":%s,"
           "\"next\":%d,\"parser_calls\":%zu,\"sandbox_calls\":%zu,\"code_calls\":%zu,"
           "\"trace_calls\":%zu,\"allocation_attempts\":%zu,\"live_bytes\":%zu,"
           "\"tc_cursor\":%llu,\"input_cursor\":%llu,\"warmups\":%ld}\n",
           operation, ret, unchanged ? "true" : "false", unfinished_call ? "true" : "false",
           tc_ready ? "true" : "false", inputs_ready ? "true" : "false", next_measurement_id,
           parser_calls, sandbox_calls, code_calls, trace_calls, total_attempts, live_bytes,
           host_tc_cursor(), host_input_cursor(), uarch_reset_rounds);
}

static void observe_resource_readers(void)
{
    /* Real readers with bounded owned backing. */
    ssize_t (*readers[])(char *) = {host_inputs_show, host_print_data_base_show,
                                  host_print_code_base_show, host_test_case_bin_read};
    const char *names[] = {"inputs_show", "data_base", "code_base", "binary"};
    for (size_t i = 0; i < sizeof(readers) / sizeof(readers[0]); i++) {
        char buffer[PAGE_SIZE], before[PAGE_SIZE];
        memset(buffer, 0xA5, sizeof(buffer));
        memcpy(before, buffer, sizeof(buffer));
        ssize_t ret = readers[i](buffer);
        if (ret > (ssize_t)sizeof(buffer)) fatal("reader exceeds owned output buffer");
        admission_record(names[i], ret, !memcmp(buffer, before, sizeof(buffer)));
    }
    admission_record("warmups_store", host_warmups_store(), true);
}

static int terminal_admission_scenario(int argc, char **argv)
{
    if (argc != 6) fatal("usage: harness terminal failure|success|parser-error|unready RCBF RDBF BAD_RCBF");
    bool failure = !strcmp(argv[2], "failure");
    bool parser_error = !strcmp(argv[2], "parser-error");
    bool unready = !strcmp(argv[2], "unready");
    if (!(failure || parser_error || unready || !strcmp(argv[2], "success")))
        fatal("unknown terminal admission scenario");
    if (init_test_case_parser() || init_input_parser()) fatal("parser initialization failed");
    measurements = owned_measurements;
    owned_sandbox.data = &owned_actor_data;
    owned_sandbox.code = &owned_actor_code;
    sandbox = &owned_sandbox;
    loaded_test_case_entry = (uint8_t *)&owned_actor_code;
    if (parser_error) {
        upload_fixture(argv[5], false, false);
        admission_record("ordinary_parser_error", last_parser_ret, true);
    }
    if (unready) {
        ssize_t ret = observe_trace(0);
        admission_record("ordinary_unready", ret, true);
    }
    upload_fixture(argv[3], false, false);
    upload_fixture(argv[4], true, false);
    trace_result = failure ? -EIO : 0;
    ssize_t trace_ret = observe_trace(1);
    admission_record("after_trace", trace_ret, true);
    if (failure) {
        /* A terminal error must dominate even these bounded, otherwise valid requests.
         * No stub models recovery; all observations concern callback admission only.
         */
        char data[MAX_FILE];
        for (size_t repeat = 0; repeat < 2; repeat++) {
            (void)read_fixture(argv[3], data);
            admission_record("test_upload", host_test_case_store(data, 0, 16), true);
            (void)read_fixture(argv[4], data);
            admission_record("input_upload", host_inputs_store(data, 0, 16), true);
            ssize_t ret = observe_trace(repeat + 2);
            admission_record("retrace", ret, true);
            observe_resource_readers();
        }
    } else {
        observe_resource_readers();
        upload_fixture(argv[3], false, false);
        upload_fixture(argv[4], true, false);
        observe_trace(2);
    }
    free_input_parser();
    free_test_case_parser();
    printf("{\"event\":\"teardown\",\"live_bytes\":%zu}\n", live_bytes);
    return live_bytes ? 66 : 0;
}

static int preparation_scenario(int argc, char **argv)
{
    if (argc != 7) fatal("usage: harness prepare SCENARIO RCBF RDBF PAGED_RDBF WRONG_ACTOR_RDBF");
    const char *scenario = argv[2];
    bool normal = !strcmp(scenario, "normal");
    bool replace_tc = !strcmp(scenario, "test-replacement");
    bool early_input = !strcmp(scenario, "input-before-test");
    bool incomplete = !strcmp(scenario, "input-incomplete");
    bool error = !strcmp(scenario, "input-error");
    bool tc_pending = !strcmp(scenario, "test-pending");
    bool input_pending = !strcmp(scenario, "input-pending");
    if (!(normal || replace_tc || early_input || incomplete || error || tc_pending || input_pending))
        fatal("unknown bounded preparation scenario");
    if (init_test_case_parser() || init_input_parser()) fatal("parser initialization failed");
    measurements = owned_measurements;
    emit("init", 0, 0);
    if (early_input) {
        upload_fixture(argv[4], true, false);
        observe_trace(0);
    } else {
        upload_fixture(argv[3], false, false);
        upload_fixture((normal || replace_tc) ? argv[4] : argv[5], true, false);
        if (normal) {
            observe_trace(0);
        } else {
            if (!replace_tc) observe_trace(0); /* Real first page leaves pending cursor zero. */
            if (replace_tc || tc_pending) {
                upload_fixture(argv[3], false, false);
                observe_trace(1);
                upload_fixture(argv[4], true, false);
            } else {
                upload_fixture(error ? argv[6] : argv[4], true, incomplete);
            }
            observe_trace(2);
        }
    }
    free_input_parser();
    free_test_case_parser();
    printf("{\"event\":\"teardown\",\"live_bytes\":%zu}\n", live_bytes);
    return live_bytes ? 66 : 0;
}

static void upload_header(const char *path, bool input)
{
    char header[16];
    FILE *file = fopen(path, "rb");
    if (!file) fatal("cannot open retry fixture");
    if (fread(header, 1, sizeof(header), file) != sizeof(header) || ferror(file))
        fatal("retry fixture lacks a complete header");
    fclose(file);
    use_inputs = input;
    use_store = true;
    /* Observe only this response: do not reinterpret unconsumed retry bytes as a new header. */
    (void)feed(header, sizeof(header), 0);
    upload_id++;
}

static int recovery_scenario(int argc, char **argv)
{
    if (argc != 6) fatal("usage: harness recover SCENARIO RCBF RDBF WRONG_ACTOR_RDBF");
    bool tc = !strcmp(argv[2], "rcbf-interrupted");
    bool error = !strcmp(argv[2], "rdbf-error");
    bool replace = !strcmp(argv[2], "rdbf-replace");
    if (!tc && !error && !replace && strcmp(argv[2], "rdbf-interrupted"))
        fatal("unknown bounded recovery scenario");
    if (init_test_case_parser() || init_input_parser()) fatal("parser initialization failed");
    measurements = owned_measurements;
    emit("init", 0, 0);
    if (tc) {
        upload_fixture(argv[3], false, true);
        observe_trace(0);
        upload_header(argv[3], false);
    } else {
        upload_fixture(argv[3], false, false);
        if (error) {
            upload_header(argv[5], true);
            observe_trace(0);
            upload_fixture(argv[4], true, false);
        } else {
            upload_fixture(argv[4], true, true);
            observe_trace(0);
            if (replace) upload_fixture(argv[4], true, false);
            else upload_header(argv[4], true);
        }
    }
    observe_trace(1); /* Only the counted host stub can run; never test-case instructions. */
    free_input_parser();
    free_test_case_parser();
    printf("{\"event\":\"teardown\",\"live_bytes\":%zu}\n", live_bytes);
    return live_bytes ? 66 : 0;
}

static int preparation_failure_scenario(int argc, char **argv)
{
    if (argc != 7 || (strcmp(argv[2], "allocation") && strcmp(argv[2], "code")) ||
        (strcmp(argv[3], "first") && strcmp(argv[3], "replacement")))
        fatal("usage: harness failure allocation|code first|replacement RCBF RDBF PAGED_RDBF");
    bool allocation = !strcmp(argv[2], "allocation");
    bool replacement = !strcmp(argv[3], "replacement");
    if (init_test_case_parser() || init_input_parser()) fatal("parser initialization failed");
    measurements = owned_measurements;
    emit("init", 0, 0);
    if (replacement) {
        upload_fixture(argv[4], false, false);
        upload_fixture(argv[6], true, false);
        observe_trace(0); /* Actual callback leaves the 33rd owned result pending. */
    }
    sandbox_result = allocation ? -ENOMEM : 0;
    code_result = allocation ? 0 : -EINVAL;
    upload_fixture(argv[4], false, false);
    observe_trace(1);

    /* Clear only the simulated error. Do not reset parsers, readiness, counters or resources. */
    sandbox_result = 0;
    code_result = 0;
    upload_fixture(argv[4], false, false);
    observe_trace(2); /* Preparing code alone must not restore old input readiness. */
    upload_fixture(argv[5], true, false);
    observe_trace(3);

    free_input_parser();
    free_test_case_parser();
    printf("{\"event\":\"teardown\",\"live_bytes\":%zu}\n", live_bytes);
    return live_bytes ? 66 : 0;
}

static void reset_parser(const char *event)
{
    void *root = use_inputs ? (void *)inputs : (void *)test_case;
    int ret = use_inputs ? reset_input_parser() : reset_test_case_parser();
    reset_root_preserved = root && root == (use_inputs ? (void *)inputs : (void *)test_case);
    // These are harness per-call observations, not persistent parser completion state.
    last_finished = false;
    last_parser_called = false;
    last_parser_ret = 0;
    emit(event, 0, ret);
    if (ret) fatal("explicit parser reset failed");
}

static void reset_upload(const char *path, bool input, bool incomplete)
{
    char data[MAX_FILE];
    size_t length = read_fixture(path, data);
    if (length < 16) fatal("reset fixture lacks a complete header");
    size_t remaining = incomplete ? length - 8 : length;
    size_t offset = 0;
    use_inputs = input;
    use_store = false; // Call actual parsers directly, never change callback admission.
    while (remaining) {
        size_t requested = remaining < PAGE_SIZE ? remaining : PAGE_SIZE;
        ssize_t ret = feed(data + offset, requested, offset);
        if (ret < 0) break;
        if (!ret || (size_t)ret > requested) fatal("invalid reset upload consumption");
        offset += (size_t)ret;
        remaining -= (size_t)ret;
    }
    upload_id++;
}

static void compare_reset_payload(const char *path)
{
    char expected[MAX_FILE];
    size_t length = read_fixture(path, expected), offset = 0;
    if (!last_finished || last_parser_ret < 0) fatal("cannot inspect incomplete/invalid payload");
    if (use_inputs) {
        if (!tracked(inputs, sizeof(*inputs)) || inputs->data_size != length ||
            !tracked(inputs->data, length))
            fatal("input comparison exceeds tracked allocation");
        if (memcmp(inputs->data, expected, length)) fatal("recovered input bytes differ");
    } else {
        if (!tracked(test_case, sizeof(*test_case)) || !n_actors || n_actors > 4 ||
            !tracked(test_case->metadata, n_actors * sizeof(*test_case->metadata)) ||
            !tracked(test_case->sections, n_actors * sizeof(*test_case->sections)))
            fatal("section comparison exceeds tracked allocation");
        for (size_t i = 0; i < n_actors; i++) {
            size_t size = test_case->metadata[i].size;
            size_t section_offset = i * sizeof(*test_case->sections) + offsetof(tc_section_t, code);
            if (offset > length || size > length - offset ||
                size > sizeof(test_case->sections[i].code) ||
                !tracked_range(test_case->sections, section_offset, size))
                fatal("section comparison exceeds fixture/allocation");
            if (memcmp((char *)test_case->sections + section_offset, expected + offset, size))
                fatal("recovered code bytes differ");
            offset += size;
        }
        if (offset != length) fatal("recovered code length differs");
    }
    printf("{\"event\":\"payload_comparison\",\"bytes\":%zu,\"equal\":true}\n", length);
}

static int reset_scenario(int argc, char **argv)
{
    if (argc != 8 || (strcmp(argv[2], "rcbf") && strcmp(argv[2], "rdbf")))
        fatal("usage: harness reset rcbf|rdbf SCENARIO INITIAL RECOVERY EXPECTED_PAYLOAD PARENT_RCBF");
    const char *scenario = argv[3];
    bool input = !strcmp(argv[2], "rdbf");
    bool repeated = !strcmp(scenario, "repeated");
    bool complete = !strcmp(scenario, "complete");
    bool error = !strcmp(scenario, "error");
    bool cycles = !strcmp(scenario, "cycles");
    bool released = !strcmp(scenario, "released");
    if (!(repeated || complete || error || cycles || released || !strcmp(scenario, "interrupted")))
        fatal("unknown bounded reset scenario");
    if (init_test_case_parser() || init_input_parser()) fatal("parser initialization failed");
    use_inputs = input;
    emit("init", 0, 0);
    if (input) reset_upload(argv[7], false, false); // Real parsed parent, not a fabricated actor count.
    use_inputs = input;
    if (released) {
        if (input) free_input_parser(); else free_test_case_parser();
        reset_parser("reset");
    } else if (repeated) {
        reset_parser("reset");
        reset_parser("reset");
    } else {
        for (size_t i = 0; i < (cycles ? 3U : 1U); i++) {
            reset_upload(argv[4], input, !complete && !error);
            reset_parser("reset");
        }
    }
    reset_upload(argv[5], input, false);
    compare_reset_payload(argv[6]); // Exact bytes, independent of the diagnostic hash.
    // Retire both parsers explicitly: only their empty root objects should remain.
    use_inputs = true;
    reset_parser("final_reset");
    use_inputs = false;
    reset_parser("final_reset");
    free_input_parser();
    free_test_case_parser();
    printf("{\"event\":\"teardown\",\"live_bytes\":%zu}\n", live_bytes);
    return live_bytes ? 66 : 0;
}

#include "attempt_upload_scenarios.inc"

ssize_t host_read_at(bool status, char *buf, loff_t pos, size_t count);

static int check_bounds(void)
{
    char buf[PAGE_SIZE] = {0};
    loff_t size = sizeof(owned_actor_code);
    n_actors = 1;
    loaded_test_case_entry = (uint8_t *)&owned_actor_code;
    memset(&owned_actor_code, 7, sizeof(owned_actor_code));
    if (host_read_at(false, buf, 0, 1) != -EIO) fatal("unready read");
    tc_ready = true;
    if (host_read_at(false, buf, -1, 1) != -EINVAL ||
        host_read_at(false, buf, size, 1) || host_read_at(false, buf, 0, 0) ||
        host_read_at(false, buf, 0, 1) != 1 || buf[0] != 7 || buf[1] ||
        host_read_at(false, buf, size - 1, 8) != 1 || buf[1])
        fatal("binary read bounds");
    inputs_ready = true;
    if (host_read_at(true, buf, 0, 1) != 1 || buf[0] != '1' || buf[1] ||
        host_read_at(true, buf, 1, 2) != 1 || buf[0] != '\n' || buf[1] ||
        host_read_at(true, buf, 2, 1))
        fatal("input status bounds");
    if (host_inputs_store(buf, 1, 16) != -EINVAL || inputs_ready ||
        host_inputs_store(buf, 0, 15) != -EINVAL ||
        host_test_case_store(buf, 1, 16) != -EINVAL || tc_ready ||
        host_test_case_store(buf, 0, 15) != -EINVAL)
        fatal("upload bounds");
    puts("bounds ok");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "bounds")) {
        if (init_test_case_parser() || init_input_parser()) fatal("init");
        int result = check_bounds();
        free_input_parser();
        free_test_case_parser();
        return live_bytes ? 66 : result;
    }
    if (argc > 1 && !strcmp(argv[1], "terminal")) return terminal_admission_scenario(argc, argv);
    if (argc > 1 && !strcmp(argv[1], "attempt")) return attempt_scenario(argc, argv);
    if (argc > 1 && !strcmp(argv[1], "trace")) return trace_scenario(argc, argv);
    if (argc > 1 && !strcmp(argv[1], "prepare")) return preparation_scenario(argc, argv);
    if (argc > 1 && !strcmp(argv[1], "recover")) return recovery_scenario(argc, argv);
    if (argc > 1 && !strcmp(argv[1], "failure")) return preparation_failure_scenario(argc, argv);
    if (argc > 1 && !strcmp(argv[1], "reset")) return reset_scenario(argc, argv);
    if ((argc != 6 && argc != 7) || (strcmp(argv[1], "rcbf") && strcmp(argv[1], "rdbf")) ||
        (strcmp(argv[2], "direct") && strcmp(argv[2], "store")))
        fatal("usage: harness rcbf|rdbf direct|store FIXTURE PREFIX_BYTES STEP_BYTES [REPLACEMENT]");
    use_inputs = !strcmp(argv[1], "rdbf");
    use_store = !strcmp(argv[2], "store");
    char data[MAX_FILE];
    size_t length = read_fixture(argv[3], data);
    size_t count = bounded_number(argv[4], length);
    size_t step = bounded_number(argv[5], PAGE_SIZE);
    if (count < 16 || step < 16) fatal("baseline requires a complete 16-byte header");
    if (argc == 7 && (!use_store || count != length))
        fatal("replacement requires store mode and a complete initial upload");
    int err = init_test_case_parser();
    if (!err) err = init_input_parser();
    if (err) fatal("unexpected parser initialization failure");
    emit("init", 0, 0);
    int status = 0;
    for (upload_id = 0; upload_id < (argc == 7 ? 2U : 1U); upload_id++) {
        if (upload_id == 1) {
            count = read_fixture(argv[6], data);
            if (count < 16) fatal("replacement requires a complete 16-byte header");
        }
        size_t offset = 0;
        while (count) {
            size_t requested = count < step ? count : step;
            ssize_t ret = feed(data + offset, requested, offset);
            if (ret <= 0 || (size_t)ret > requested) { status = 65; break; }
            offset += (size_t)ret;
            count -= (size_t)ret;
        }
        if (status) break;
    }
    free_input_parser();
    free_test_case_parser();
    printf("{\"event\":\"teardown\",\"live_bytes\":%zu}\n", live_bytes);
    if (live_bytes) status = 66;
    for (size_t i = 0; i < MAX_BLOCKS; i++)
        if (blocks[i].pointer) host_free(blocks[i].pointer);
    return status;
}
