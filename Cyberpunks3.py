#!/usr/bin/env python3

import hashlib
import json
import signal
import time
import zlib

from dataclasses import dataclass, asdict
from pathlib import Path

from blake3 import blake3


# ============================================================
# GODCHAIN CONFIGURATION
# ============================================================

NETWORKS = {
    "TESTNET": {
        "name": "GODCHAIN-TESTNET",
        "version": "4.0-testnet",
        "difficulty": 3,
        "block_reward": 50,
        "block_interval": 5,
        "chain_file": Path(
            "data/testnet/godchain.json"
        ),
    },

    "MAINNET": {
        "name": "GODCHAIN-MAINNET",
        "version": "4.0-mainnet",
        "difficulty": 5,
        "block_reward": 50,
        "block_interval": 10,
        "chain_file": Path(
            "data/mainnet/godchain.json"
        ),
    },
}


# ------------------------------------------------------------
# Explicit network selection
# ------------------------------------------------------------

NETWORK_MODE = "TESTNET"

if NETWORK_MODE not in NETWORKS:
    raise RuntimeError(
        f"Unknown network: {NETWORK_MODE}"
    )


CONFIG = NETWORKS[NETWORK_MODE]

NETWORK = CONFIG["name"]
VERSION = CONFIG["version"]
DIFFICULTY = CONFIG["difficulty"]
BLOCK_REWARD = CONFIG["block_reward"]
BLOCK_INTERVAL = CONFIG["block_interval"]
CHAIN_FILE = CONFIG["chain_file"]

PBKDF2_ITERATIONS = 2048

RUNNING = True


# ============================================================
# BASIC ENCODING / HASHING
# ============================================================

def canonical(obj) -> bytes:

    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def sha256(data: bytes) -> bytes:

    return hashlib.sha256(
        data
    ).digest()


def sha256_hex(data: bytes) -> str:

    return hashlib.sha256(
        data
    ).hexdigest()


def blake3_256(data: bytes) -> bytes:

    return blake3(
        data
    ).digest(length=32)


# ============================================================
# TEST-ONLY DERIVATIVES
# ============================================================

def tiger128_test(data: bytes) -> bytes:
    """
    TEST-ONLY 128-bit derivative.

    This is not the standardized Tiger algorithm.
    """

    return sha256(
        b"TIGER128|TEST-ONLY|" +
        data
    )[:16]


def haval192_test(data: bytes) -> bytes:
    """
    TEST-ONLY 192-bit derivative.

    This is not the standardized HAVAL algorithm.
    """

    return sha256(
        b"HAVAL192|TEST-ONLY|" +
        data
    )[:24]


# ============================================================
# JOATT + BLAKE3 EVOLUTION
# ============================================================

def joatt(
    payload: bytes,
    previous_state: bytes,
) -> dict:
    """
    Complete JOATT transformation.

    BLAKE3 is applied first as the outer
    state-evolution layer.
    """

    # --------------------------------------------------------
    # 1. BLAKE3 evolutionary layer
    # --------------------------------------------------------

    blake3_state = blake3_256(
        b"JOATT-INVERSE-BLAKE3|" +
        NETWORK.encode() +
        b"|" +
        previous_state +
        b"|" +
        payload
    )

    # --------------------------------------------------------
    # 2. JOATT domain separation
    # --------------------------------------------------------

    normalized = (
        b"JOATT|" +
        NETWORK.encode() +
        b"|" +
        previous_state +
        b"|" +
        blake3_state +
        b"|" +
        payload
    )

    # --------------------------------------------------------
    # 3. SHA-256 root
    # --------------------------------------------------------

    root = sha256(
        normalized
    )

    # --------------------------------------------------------
    # 4. PBKDF2-HMAC-SHA512
    # --------------------------------------------------------

    pbkdf = hashlib.pbkdf2_hmac(
        "sha512",
        root,
        b"JOATT-SALT-TEST-ONLY",
        PBKDF2_ITERATIONS,
        64,
    )

    # --------------------------------------------------------
    # 5. Tiger128 test derivative
    # --------------------------------------------------------

    tiger128 = tiger128_test(
        pbkdf
    )

    # --------------------------------------------------------
    # 6. HAVAL192 test derivative
    # --------------------------------------------------------

    haval192 = haval192_test(
        tiger128 + pbkdf
    )

    # --------------------------------------------------------
    # 7. Adler-32
    # --------------------------------------------------------

    adler = zlib.adler32(
        haval192
    ) & 0xffffffff

    adler_bytes = adler.to_bytes(
        4,
        "big",
    )

    # --------------------------------------------------------
    # 8. 64-bit JOATT identifier
    # --------------------------------------------------------

    identifier64 = sha256(
        b"JOATT-ID64|" +
        blake3_state +
        previous_state +
        tiger128 +
        haval192 +
        adler_bytes
    )[:8]

    # --------------------------------------------------------
    # 9. Final 256-bit evolved state
    # --------------------------------------------------------

    state256 = sha256(
        b"JOATT-STATE256|" +
        blake3_state +
        previous_state +
        root +
        pbkdf +
        tiger128 +
        haval192 +
        identifier64
    )

    return {

        "algorithm":
            "JOATT-BLAKE3-EVOLVED-TEST",

        "blake3_inverse256":
            blake3_state.hex(),

        "root_sha256":
            root.hex(),

        "pbkdf2_hmac_sha512":
            pbkdf.hex(),

        "tiger128_test":
            tiger128.hex(),

        "haval192_test":
            haval192.hex(),

        "adler32":
            f"{adler:08x}",

        "identifier64":
            identifier64.hex(),

        "state256":
            state256.hex(),
    }


# ============================================================
# JOATT VALIDATION
# ============================================================

def validate_joatt(result: dict) -> bool:

    lengths = {

        "blake3_inverse256": 64,

        "root_sha256": 64,

        "pbkdf2_hmac_sha512": 128,

        "tiger128_test": 32,

        "haval192_test": 48,

        "adler32": 8,

        "identifier64": 16,

        "state256": 64,
    }

    for name, expected in lengths.items():

        if name not in result:
            return False

        value = result[name]

        if len(value) != expected:
            return False

        try:
            int(value, 16)
        except ValueError:
            return False

    return True


# ============================================================
# BLOCK
# ============================================================

@dataclass
class Block:

    index: int
    timestamp: float
    previous_hash: str
    transactions: list

    joatt_identifier: str
    joatt_state: str

    nonce: int = 0
    hash: str = ""

    # --------------------------------------------------------
    # Canonical block header
    # --------------------------------------------------------

    def header(self):

        return {

            "index":
                self.index,

            "timestamp":
                self.timestamp,

            "previous_hash":
                self.previous_hash,

            "transactions":
                self.transactions,

            "joatt_identifier":
                self.joatt_identifier,

            "joatt_state":
                self.joatt_state,

            "nonce":
                self.nonce,
        }

    # --------------------------------------------------------
    # Block hash
    # --------------------------------------------------------

    def calculate_hash(self):

        return sha256_hex(
            canonical(
                self.header()
            )
        )

    # --------------------------------------------------------
    # Proof of work
    # --------------------------------------------------------

    def mine(self):

        target = "0" * DIFFICULTY

        while RUNNING:

            self.hash = (
                self.calculate_hash()
            )

            if self.hash.startswith(
                target
            ):
                return True

            self.nonce += 1

        return False


# ============================================================
# GODCHAIN
# ============================================================

class GodChain:

    def __init__(self):

        self.chain = []
        self.pending = []

        CHAIN_FILE.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        if CHAIN_FILE.exists():

            try:

                self.load()

                if not self.validate():

                    raise RuntimeError(
                        "Stored chain failed validation"
                    )

                print(
                    f"[CHAIN] Loaded {NETWORK}"
                )

            except Exception as error:

                print(
                    f"[CHAIN] Reset: {error}"
                )

                self.chain = []

                self.create_genesis()

        else:

            self.create_genesis()

    # ========================================================
    # GENESIS
    # ========================================================

    def create_genesis(self):

        previous_state = (
            b"\x00" * 32
        )

        transactions = [{

            "type":
                "GENESIS",

            "network":
                NETWORK,

            "version":
                VERSION,

            "message":
                "GODCHAIN GENESIS",

            "vector":
                "1011",
        }]

        result = joatt(
            canonical(
                transactions
            ),
            previous_state,
        )

        if not validate_joatt(
            result
        ):

            raise RuntimeError(
                "Genesis JOATT validation failed"
            )

        genesis = Block(

            index=0,

            timestamp=0,

            previous_hash=
                "0" * 64,

            transactions=
                transactions,

            joatt_identifier=
                result[
                    "identifier64"
                ],

            joatt_state=
                result[
                    "state256"
                ],
        )

        genesis.hash = (
            genesis.calculate_hash()
        )

        self.chain = [
            genesis
        ]

        self.save()

    # ========================================================
    # LATEST BLOCK
    # ========================================================

    @property
    def latest(self):

        return self.chain[-1]

    # ========================================================
    # TRANSACTIONS
    # ========================================================

    def add_transaction(
        self,
        sender,
        recipient,
        amount,
    ):

        if amount <= 0:

            raise ValueError(
                "Amount must be positive"
            )

        transaction = {

            "sender":
                sender,

            "recipient":
                recipient,

            "amount":
                amount,

            "timestamp":
                time.time(),
        }

        self.pending.append(
            transaction
        )

        return transaction

    # ========================================================
    # EVOLVE JOATT STATE
    # ========================================================

    def evolve_state(
        self,
        transactions,
    ):

        previous_state = bytes.fromhex(
            self.latest.joatt_state
        )

        payload = canonical({

            "height":
                len(self.chain),

            "previous_hash":
                self.latest.hash,

            "transactions":
                transactions,

            "network":
                NETWORK,
        })

        result = joatt(
            payload,
            previous_state,
        )

        if not validate_joatt(
            result
        ):

            raise RuntimeError(
                "JOATT state validation failed"
            )

        return result

    # ========================================================
    # MINE BLOCK
    # ========================================================

    def mine_block(self):

        transactions = list(
            self.pending
        )

        transactions.append({

            "type":
                "MINING_REWARD",

            "sender":
                NETWORK,

            "recipient":
                "GOD_MINER",

            "amount":
                BLOCK_REWARD,

            "timestamp":
                time.time(),
        })

        # ----------------------------------------------------
        # Evolve JOATT
        # ----------------------------------------------------

        result = self.evolve_state(
            transactions
        )

        # ----------------------------------------------------
        # Construct block
        # ----------------------------------------------------

        block = Block(

            index=
                len(self.chain),

            timestamp=
                time.time(),

            previous_hash=
                self.latest.hash,

            transactions=
                transactions,

            joatt_identifier=
                result[
                    "identifier64"
                ],

            joatt_state=
                result[
                    "state256"
                ],
        )

        print()
        print(
            f"[MINING] "
            f"{NETWORK} "
            f"block={block.index}"
        )

        print(
            "[BLAKE3] "
            f"{result['blake3_inverse256']}"
        )

        print(
            "[JOATT-ID64] "
            f"{block.joatt_identifier}"
        )

        print(
            "[JOATT-STATE256] "
            f"{block.joatt_state}"
        )

        started = time.time()

        if not block.mine():

            return False

        elapsed = (
            time.time() -
            started
        )

        self.chain.append(
            block
        )

        self.pending.clear()

        print(
            f"[BLOCK] "
            f"index={block.index} "
            f"nonce={block.nonce} "
            f"time={elapsed:.3f}s"
        )

        print(
            f"[HASH] "
            f"{block.hash}"
        )

        return True

    # ========================================================
    # VALIDATE CHAIN
    # ========================================================

    def validate(self):

        if not self.chain:
            return False

        genesis = self.chain[0]

        if genesis.previous_hash != (
            "0" * 64
        ):
            return False

        if genesis.hash != (
            genesis.calculate_hash()
        ):
            return False

        for index in range(
            1,
            len(self.chain)
        ):

            current = self.chain[index]
            previous = self.chain[index - 1]

            # Hash integrity
            if current.hash != (
                current.calculate_hash()
            ):
                return False

            # Previous block linkage
            if current.previous_hash != (
                previous.hash
            ):
                return False

            # Proof of work
            if not current.hash.startswith(
                "0" * DIFFICULTY
            ):
                return False

            # JOATT state sizes
            if len(
                current.joatt_state
            ) != 64:
                return False

            if len(
                current.joatt_identifier
            ) != 16:
                return False

        return True

    # ========================================================
    # BALANCE
    # ========================================================

    def balance(
        self,
        address,
    ):

        balance = 0

        for block in self.chain:

            for transaction in (
                block.transactions
            ):

                if (
                    transaction.get(
                        "sender"
                    )
                    == address
                ):

                    balance -= (
                        transaction[
                            "amount"
                        ]
                    )

                if (
                    transaction.get(
                        "recipient"
                    )
                    == address
                ):

                    balance += (
                        transaction[
                            "amount"
                        ]
                    )

        return balance

    # ========================================================
    # SAVE
    # ========================================================

    def save(self):

        data = {

            "name":
                "GODCHAIN",

            "network":
                NETWORK,

            "version":
                VERSION,

            "difficulty":
                DIFFICULTY,

            "block_reward":
                BLOCK_REWARD,

            "chain":
                [
                    asdict(block)
                    for block in self.chain
                ],
        }

        temporary = (
            CHAIN_FILE.with_suffix(
                ".tmp"
            )
        )

        temporary.write_text(
            json.dumps(
                data,
                indent=2,
            )
        )

        temporary.replace(
            CHAIN_FILE
        )

    # ========================================================
    # LOAD
    # ========================================================

    def load(self):

        data = json.loads(
            CHAIN_FILE.read_text()
        )

        if data.get(
            "network"
        ) != NETWORK:

            raise RuntimeError(
                "Network mismatch"
            )

        self.chain = [

            Block(**block)

            for block
            in data["chain"]
        ]


# ============================================================
# SIGNAL HANDLING
# ============================================================

def shutdown(
    signum,
    frame,
):

    global RUNNING

    print(
        "\n[SHUTDOWN] Requested."
    )

    RUNNING = False


signal.signal(
    signal.SIGINT,
    shutdown,
)

signal.signal(
    signal.SIGTERM,
    shutdown,
)


# ============================================================
# AUTOMATION ENGINE
# ============================================================

def automate():

    chain = GodChain()

    print()
    print("=" * 68)
    print("             GODCHAIN / JOATT / BLAKE3")
    print("=" * 68)
    print(
        f"MODE       : {NETWORK_MODE}"
    )
    print(
        f"NETWORK    : {NETWORK}"
    )
    print(
        f"VERSION    : {VERSION}"
    )
    print(
        f"DIFFICULTY : {DIFFICULTY}"
    )
    print(
        f"REWARD     : {BLOCK_REWARD}"
    )
    print(
        f"INTERVAL   : {BLOCK_INTERVAL}s"
    )
    print(
        f"CHAIN      : {CHAIN_FILE}"
    )
    print("=" * 68)

    while RUNNING:

        try:

            # ------------------------------------------------
            # Validate existing chain
            # ------------------------------------------------

            if not chain.validate():

                raise RuntimeError(
                    "CHAIN VALIDATION FAILED"
                )

            print(
                f"[VALID] "
                f"height="
                f"{len(chain.chain) - 1}"
            )

            # ------------------------------------------------
            # Evolve + mine
            # ------------------------------------------------

            chain.mine_block()

            # ------------------------------------------------
            # Validate result
            # ------------------------------------------------

            if not chain.validate():

                raise RuntimeError(
                    "POST-MINING VALIDATION FAILED"
                )

            # ------------------------------------------------
            # Persist
            # ------------------------------------------------

            chain.save()

            print(
                f"[SAVE] "
                f"{CHAIN_FILE}"
            )

            # ------------------------------------------------
            # Wait
            # ------------------------------------------------

            for _ in range(
                BLOCK_INTERVAL
            ):

                if not RUNNING:
                    break

                time.sleep(1)

        except Exception as error:

            print(
                f"[ERROR] "
                f"{error}"
            )

            time.sleep(5)

    # ========================================================
    # CLEAN SHUTDOWN
    # ========================================================

    chain.save()

    print()
    print(
        "[GODCHAIN] "
        "Stopped safely."
    )

    print(
        f"[GODCHAIN] "
        f"Final height="
        f"{len(chain.chain) - 1}"
    )


# ============================================================
# ENTRY POINT
# ============================================================

if __name__ == "__main__":

    automate()