//! Host harness for the real C guest, run by `crates/airbender-crypto-c/tests/rv32-runtime.py`.
//! It lives here because the crypto crates do not depend on host tooling.
//!
//! The guest reads a scenario word, then (in `csr-oracle` builds) sends its hint queries, which
//! Airbender's `QueryDispatcher` serves with airbender-crypto's responder (`CryptoHints`), as a
//! host does. The answers served must be exactly the tape that a native build of the same fixture
//! recorded, the guest must read every word of them, and any changed word must make the guest
//! fail or leave every result as it was.
use airbender_crypto::hints::CryptoHints;
use airbender_host::raw::{NonDeterminismCSRSource, RamPeek};
use airbender_host::{ExecutionResult, TranspilerRunner, TranspilerRunnerBuilder};
use airbender_oracle::processor::{GuestSource, OracleQueryProcessor, QueryDispatcher, RunMode};
use airbender_oracle::query_ids::FIELD_OPS_ADVISE_QUERY_ID;
use airbender_oracle::QuerierMemory;
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::ops::Range;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

/// The secp256k1 base field modulus, as little-endian words
const SECP256K1_P: [u32; 8] = [
    0xffff_fc2f,
    0xffff_fffe,
    0xffff_ffff,
    0xffff_ffff,
    0xffff_ffff,
    0xffff_ffff,
    0xffff_ffff,
    0xffff_ffff,
];
/// Tapes up to this size are tampered at every word; longer ones at a sample
const TAMPER_ALL_UP_TO: usize = 512;
/// The words drawn at random from a longer tape, besides the ends of every answer
const TAMPER_SAMPLE: usize = 256;

/// A guest query: its ID, and its field op (0 for the ModExp advice)
#[derive(Clone, Copy, Debug)]
struct Query {
    id: u32,
    op: u32,
}

impl Query {
    /// A secp256k1 square root (op 0), answered with the root's Montgomery words, then the flag:
    /// the other root is a valid answer too
    fn is_secp256k1_root(&self, words: &Range<usize>) -> bool {
        self.id == FIELD_OPS_ADVISE_QUERY_ID && self.op == 0 && words.len() == 9
    }
}

/// A query and the tape positions of its answer
type Answer = (Query, Range<usize>);

/// What the guest asked and read in a run
#[derive(Default)]
struct Log {
    /// CSR words read: the scenario, then the answers
    read: usize,
    /// The cycles of the run, if it stopped
    cycles: usize,
    /// The words of the honest answers, in the order served: the hint tape of the run
    tape: Vec<u32>,
    /// The queries, with the tape positions of their answers
    answers: Vec<Answer>,
}

/// How the answers of a run depart from the honest ones, by tape position
#[derive(Clone, Copy, Debug)]
enum Tamper {
    Nothing,
    /// The word at the position has its low bit flipped
    Flip(usize),
    /// The words from the position on are missing
    Truncate(usize),
    /// Every word is zero
    Zeroes,
    /// Every secp256k1 square root is the other root
    OtherRoots,
}

/// airbender-crypto's responder for the hints, with its answers logged and then tampered with
struct Responder {
    tamper: Tamper,
    log: Rc<RefCell<Log>>,
}

impl OracleQueryProcessor for Responder {
    fn supported_memory_query_ids(&self) -> Vec<u32> {
        CryptoHints.supported_memory_query_ids()
    }

    fn process_memory_query(
        &mut self,
        query_id: u32,
        input_word: usize,
        memory: &dyn QuerierMemory,
        mode: RunMode,
        native_run_responses: &mut Vec<u32>,
        guest_run_responses: &mut Vec<u32>,
    ) {
        let answered_from = guest_run_responses.len();
        CryptoHints.process_memory_query(
            query_id,
            input_word,
            memory,
            mode,
            native_run_responses,
            guest_run_responses,
        );
        // the op of a field hint is the first word of its request
        let op = if query_id == FIELD_OPS_ADVISE_QUERY_ID {
            memory.read_u32(input_word).expect("the request is read")
        } else {
            0
        };
        let query = Query { id: query_id, op };
        let words = {
            let mut log = self.log.borrow_mut();
            let start = log.tape.len();
            log.tape
                .extend_from_slice(&guest_run_responses[answered_from..]);
            let words = start..log.tape.len();
            log.answers.push((query, words.clone()));
            words
        };
        match self.tamper {
            Tamper::Nothing => {}
            Tamper::Flip(position) => {
                if words.contains(&position) {
                    guest_run_responses[answered_from + position - words.start] ^= 1;
                }
            }
            Tamper::Truncate(len) => {
                let kept = len.saturating_sub(words.start).min(words.len());
                guest_run_responses.truncate(answered_from + kept);
            }
            Tamper::Zeroes => guest_run_responses[answered_from..].fill(0),
            Tamper::OtherRoots => {
                if query.is_secp256k1_root(&words) {
                    negate_secp256k1(&mut guest_run_responses[answered_from..answered_from + 8]);
                }
            }
        }
    }
}

/// The CSR source of a run, Airbender's `GuestSource` (the scenario word, then the oracle), with
/// the guest's reads counted. The dispatcher prints what the guest writes to the UART (e.g. a
/// panic message) and panics on a read past an answer.
struct CountedReads {
    source: GuestSource,
    log: Rc<RefCell<Log>>,
}

impl NonDeterminismCSRSource for CountedReads {
    fn read(&mut self) -> u32 {
        self.log.borrow_mut().read += 1;
        self.source.read()
    }

    fn write_with_memory_access<R: RamPeek + ?Sized>(&mut self, ram: &R, value: u32) {
        self.source.write_with_memory_access(ram, value);
    }

    fn write_with_memory_access_raw(&mut self, ram: &[u32], value: u32) {
        self.source.write_with_memory_access_raw(ram, value);
    }

    fn write_with_memory_access_dyn(&mut self, ram: &dyn RamPeek, value: u32) {
        self.source.write_with_memory_access_dyn(ram, value);
    }
}

fn runner(path: &Path) -> TranspilerRunner {
    TranspilerRunnerBuilder::new(path)
        .with_text_path(path.with_extension("text"))
        .with_ram_bound(1 << 24)
        .with_cycles(1_000_000_000)
        .build()
        .unwrap()
}

/// The output registers and final PC of a run that stopped, or the error of one that failed
#[derive(Debug, PartialEq)]
enum Outcome {
    Stopped { output: [u32; 8], final_pc: u32 },
    Failed(String),
}

/// Runs the guest on `scenario` with the oracle of a host, a `QueryDispatcher` with the
/// responder for the hints, whose answers `tamper` changes
fn run(runner: &TranspilerRunner, scenario: u32, tamper: Tamper) -> (Outcome, Log) {
    let log = Rc::new(RefCell::new(Log::default()));
    let mut oracle = QueryDispatcher::new(RunMode::RiscVRun);
    oracle.add_external_processor(Responder {
        tamper,
        log: log.clone(),
    });
    let source = CountedReads {
        source: GuestSource::new([scenario], oracle),
        log: log.clone(),
    };
    let result = catch_unwind(AssertUnwindSafe(|| runner.run_with_source(source)));
    let mut log = log.take();
    let outcome = match result {
        Ok(Ok(ExecutionResult {
            receipt,
            cycles_executed,
            reached_end: true,
            final_pc,
            ..
        })) => {
            log.cycles = cycles_executed;
            Outcome::Stopped {
                output: receipt.output,
                final_pc,
            }
        }
        Ok(Ok(result)) => Outcome::Failed(format!("did not stop: {result:?}")),
        Ok(Err(error)) => Outcome::Failed(format!("host error: {error}")),
        Err(panic) => Outcome::Failed(
            panic
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| panic.downcast_ref::<&str>().map(|text| text.to_string()))
                .unwrap_or_default(),
        ),
    };
    (outcome, log)
}

/// A guest failure: its panic (an illegal instruction), or a read past the end of an answer,
/// which the dispatcher refuses
fn trapped(outcome: &Outcome) -> bool {
    matches!(outcome, Outcome::Failed(text)
        if text.contains("Illegal instruction") || text.contains("no response is prepared"))
}

/// A deterministic generator for the sample (xorshift64*)
struct Sampler(u64);

impl Sampler {
    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 32) as usize % bound
    }
}

/// The tape positions to tamper with: every word of a short tape; otherwise the first and last
/// word of every answer, and `TAMPER_SAMPLE` more drawn with a fixed seed
fn tamper_positions(tape_len: usize, answers: &[Answer]) -> Vec<usize> {
    if tape_len <= TAMPER_ALL_UP_TO {
        return (0..tape_len).collect();
    }
    let mut positions = BTreeSet::new();
    for (_, words) in answers {
        positions.insert(words.start);
        positions.insert(words.end - 1);
    }
    let mut sampler = Sampler(0x5eed_0f7a_9e00);
    let target = positions.len() + TAMPER_SAMPLE.min(tape_len - positions.len());
    while positions.len() < target {
        positions.insert(sampler.below(tape_len));
    }
    positions.into_iter().collect()
}

/// `-x` modulo the secp256k1 prime, for the little-endian words of an `x` below it
fn negate_secp256k1(words: &mut [u32]) {
    if words.iter().all(|word| *word == 0) {
        return;
    }
    let mut borrow = 0;
    for (word, p) in words.iter_mut().zip(SECP256K1_P) {
        let difference = u64::from(p)
            .wrapping_sub(u64::from(*word))
            .wrapping_sub(borrow);
        *word = difference as u32;
        borrow = difference >> 63;
    }
}

#[test]
#[ignore = "requires an RV32 C image; run crypto-c/tests/rv32-runtime.py"]
fn c_runtime_image() {
    let path = PathBuf::from(std::env::var_os("CRYPTO_C_IMAGE").expect("CRYPTO_C_IMAGE"));
    // The native fixture's tape, one hex word per line (empty without `csr-oracle`), and the
    // digest of its results
    let tape: Vec<u32> =
        std::fs::read_to_string(std::env::var_os("CRYPTO_C_TAPE").expect("CRYPTO_C_TAPE"))
            .unwrap()
            .lines()
            .map(|word| u32::from_str_radix(word, 16).unwrap())
            .collect();
    let digest = u32::from_str_radix(
        &std::env::var("CRYPTO_C_DIGEST").expect("CRYPTO_C_DIGEST"),
        16,
    )
    .unwrap();
    let mode = std::env::var("CRYPTO_C_FEATURES").unwrap_or_default();
    let reads_hints = mode
        .split_whitespace()
        .any(|feature| feature == "csr-oracle");
    assert_eq!(
        !tape.is_empty(),
        reads_hints,
        "a tape for csr-oracle builds only"
    );
    let runner = runner(&path);

    // The honest run: every result as natively, the answers of the dispatcher are the tape of
    // the native recording, and the guest reads every word of them (a read past an answer fails
    // the run)
    let (honest, log) = run(&runner, 0, Tamper::Nothing);
    let Outcome::Stopped { output, final_pc } = honest else {
        panic!("C runtime fixture failed: {honest:?}");
    };
    assert_eq!(output[0], 0, "C runtime fixture");
    assert_eq!(output[1], digest, "the results differ from the native ones");
    assert!(
        log.tape == tape,
        "the dispatcher served {} words, which are not the {} of the native recording",
        log.tape.len(),
        tape.len()
    );
    assert_eq!(log.read, 1 + tape.len(), "the answers are not read exactly");
    // Builds without csr-oracle send no query at all
    assert_eq!(!log.answers.is_empty(), reads_hints);
    let honest_cycles = log.cycles;
    let answers = log.answers;
    assert!(
        answers.iter().all(|(_, words)| !words.is_empty()),
        "a query took no answer"
    );
    let accepted = |outcome: &Outcome| *outcome == Outcome::Stopped { output, final_pc };

    let (mut tampered, mut unchanged) = (0, 0);
    if reads_hints {
        // Answers cut short trap, at the last word or halfway
        for len in [tape.len() - 1, tape.len() / 2] {
            let (outcome, _) = run(&runner, 0, Tamper::Truncate(len));
            assert!(trapped(&outcome), "{len} words of answers: {outcome:?}");
        }
        // The other root in every secp256k1 square-root answer is valid too, and must leave every
        // result unchanged
        let roots = answers
            .iter()
            .filter(|(query, words)| query.is_secp256k1_root(words))
            .count();
        assert!(roots > 0, "the fixture takes square roots");
        let (outcome, _) = run(&runner, 0, Tamper::OtherRoots);
        assert!(accepted(&outcome), "the other roots: {outcome:?}");
        // All-zero answers trap
        let (outcome, _) = run(&runner, 0, Tamper::Zeroes);
        assert!(trapped(&outcome), "all-zero answers: {outcome:?}");

        // Tampered words (XOR 1): the guest fails, or every result is as it was
        let positions = tamper_positions(tape.len(), &answers);
        tampered = positions.len();
        let unchanged_count = AtomicUsize::new(0);
        let unexpected = Mutex::new(Vec::new());
        let next = AtomicUsize::new(0);
        let threads = std::thread::available_parallelism()
            .map_or(1, |n| n.get())
            .min(8);
        let hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        std::thread::scope(|scope| {
            for _ in 0..threads {
                scope.spawn(|| {
                    let runner = self::runner(&path);
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some(&position) = positions.get(i) else {
                            break;
                        };
                        let (outcome, _) = run(&runner, 0, Tamper::Flip(position));
                        if accepted(&outcome) {
                            unchanged_count.fetch_add(1, Ordering::Relaxed);
                        } else if !trapped(&outcome) {
                            unexpected.lock().unwrap().push((position, outcome));
                        }
                    }
                });
            }
        });
        std::panic::set_hook(hook);
        let unexpected = unexpected.into_inner().unwrap();
        assert!(
            unexpected.is_empty(),
            "tampered words that neither trapped nor left the results unchanged: {unexpected:?}"
        );
        unchanged = unchanged_count.into_inner();
    }
    println!(
        "FullUnsigned C runtime: features={mode:?}, cycles={honest_cycles}, tape words={}, \
         queries={}, tampered positions={tampered} ({unchanged} left the results unchanged)",
        tape.len(),
        answers.len(),
    );
}
