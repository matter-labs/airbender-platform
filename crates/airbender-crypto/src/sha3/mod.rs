#[cfg(not(any(
    target_arch = "riscv32",
    all(target_arch = "riscv64", target_os = "none")
)))]
mod naive;
#[cfg(not(any(
    target_arch = "riscv32",
    all(target_arch = "riscv64", target_os = "none")
)))]
pub use self::naive::Keccak256;

#[cfg(any(test, all(target_arch = "riscv64", target_os = "none")))]
mod rv64;
#[cfg(all(target_arch = "riscv64", target_os = "none"))]
pub use rv64::Keccak256;

#[cfg(any(
    test,
    any(target_arch = "riscv32", feature = "testing", feature = "sha3_tests")
))]
pub mod delegated;

#[cfg(target_arch = "riscv32")]
pub use self::delegated::Keccak256;

// TODO: Add a platform-native guest integration harness for delegated Keccak tests.
