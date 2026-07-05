# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] — 2026-07-06

Initial public release, extracted from the Hypervault Android application.

### Added
- Argon2id (Bouncy Castle engine) and HKDF-SHA-256 key derivation
- AES-256-GCM authenticated encryption
- Master key hierarchy (master password + Secret Key → MUK → KEK → DEK) and Secret Key format
- HV1 encrypted vault container format
- Streaming attachment encryption codec
- PIN-based key wrapping
- HVS1 record sharing: X25519 key agreement, Ed25519 signatures, share fingerprints
- TOTP (RFC 6238) and Base32
- Wallet stack: BIP-39, BIP-32, SLIP-10, Base58, Bech32, BTC/EVM/Solana addresses,
  air-gapped EVM signing (RLP, EIP-1559, Keccak)
- Zeroable secret memory containers and CSPRNG access point
