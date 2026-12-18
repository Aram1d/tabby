/**
 * FIDO/U2F security key (`sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`)
 * support: the device abstraction, the PIN/touch flow, and the wire protocol of
 * OpenSSH's `ssh-sk-helper`.
 *
 * Everything in this file is pure (no Angular, no I/O) so it can be unit tested.
 * The part that spawns `ssh-sk-helper` lives in `skHelperDevice.ts`.
 */

export const SK_ED25519 = 'sk-ssh-ed25519@openssh.com'
export const SK_ECDSA_P256 = 'sk-ecdsa-sha2-nistp256@openssh.com'

/** Key flag stored in the key stub: the key was created with `-O verify-required`. */
export const SK_FLAG_USER_VERIFICATION = 0x04

export function isSkAlgorithm (algorithm: string): boolean {
    return algorithm === SK_ED25519 || algorithm === SK_ECDSA_P256
}

/** What the authenticator is asked to sign. Structurally identical to russh's `SkSignRequest`. */
export interface SkSignRequest {
    algorithm: string
    application: string
    flags: number
    keyHandle: Uint8Array
    data: Uint8Array
    clientDataHash: Uint8Array
}

/**
 * The authenticator's answer. Structurally identical to russh's `SkAssertion`.
 * `signature` is raw 64 bytes for Ed25519 and ASN.1 DER for ECDSA.
 */
export interface SkAssertion {
    signature: Uint8Array
    authFlags: number
    counter: number
}

export type SecurityKeyErrorCode =
    | 'no-device'
    | 'pin-required'
    | 'pin-invalid'
    | 'cancelled'
    | 'timeout'
    | 'unsupported'
    | 'helper-missing'
    | 'protocol'
    | 'failed'

export class SecurityKeyError extends Error {
    readonly code: SecurityKeyErrorCode

    constructor (code: SecurityKeyErrorCode, message: string) {
        super(message)
        this.name = 'SecurityKeyError'
        this.code = code
    }
}

export interface SecurityKeyDevice {
    /**
     * Signs `request`. `pin` is null until the device asked for one.
     * Aborting `signal` must stop the device from waiting for the user.
     */
    sign: (request: SkSignRequest, pin: string|null, signal?: AbortSignal) => Promise<SkAssertion>
}

export interface SecurityKeyHooks {
    /** Called right before the device waits for the user to touch the key. */
    notifyTouch: (request: SkSignRequest) => void
    /** Asks for the FIDO2 PIN. Resolve to null to cancel. */
    promptPin: () => Promise<string|null>
}

/** The error every step reports once the authentication was aborted (the session is gone). */
export function abortedError (): SecurityKeyError {
    return new SecurityKeyError('cancelled', 'Security key authentication was aborted')
}

/**
 * Builds the callback passed to russh's `authenticateWithSecurityKey`, adding the
 * touch notification and the PIN prompt around a device.
 *
 * At most one PIN is sent per authentication, like OpenSSH does: a FIDO2 key blocks
 * itself after a few consecutive wrong PINs, so retrying here would spend the
 * attempts the user has left.
 * The PIN only lives in this closure, for the duration of one authentication.
 *
 * Once `signal` is aborted nothing more is asked of the user or the device, and an
 * assertion that still arrives is discarded.
 */
export function createSignCallback (
    device: SecurityKeyDevice,
    hooks: SecurityKeyHooks,
    signal?: AbortSignal,
): (request: SkSignRequest) => Promise<SkAssertion> {
    const throwIfAborted = () => {
        if (signal?.aborted) {
            throw abortedError()
        }
    }
    return async request => {
        let pin: string|null = null
        while (true) {
            throwIfAborted()
            hooks.notifyTouch(request)
            try {
                const assertion = await device.sign(request, pin, signal)
                throwIfAborted()
                return assertion
            } catch (e) {
                // whatever the device reported, an abort is the reason
                throwIfAborted()
                const pinProblem = e instanceof SecurityKeyError && (e.code === 'pin-required' || e.code === 'pin-invalid')
                if (!pinProblem || pin !== null) {
                    throw e
                }
                pin = await hooks.promptPin()
                throwIfAborted()
                if (pin === null) {
                    throw new SecurityKeyError('cancelled', 'PIN entry cancelled')
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Loading the key stub
// ---------------------------------------------------------------------------

export type SkStubParseError = 'not-security-key' | 'passphrase-required' | 'other'

/**
 * Classifies what russh's `SecurityKey.parse` threw. Its messages have a stable shape:
 * `SkKey(NotSecurityKey(..))`, `SkKey(PassphraseRequired)`, or `SkKey(Key(..))` for
 * anything else (an unreadable file, a wrong passphrase).
 */
export function classifySkStubParseError (e: unknown): SkStubParseError {
    const message = e instanceof Error ? e.message : String(e)
    if (message.includes('SkKey(PassphraseRequired)')) {
        return 'passphrase-required'
    }
    if (message.includes('SkKey(NotSecurityKey(')) {
        return 'not-security-key'
    }
    return 'other'
}

export interface SkStubHooks<K> {
    /** Parses the key file, with a passphrase if one is given. */
    parse: (passphrase?: string) => Promise<K>
    loadSavedPassphrase: () => Promise<string|null>
    savePassphrase: (passphrase: string) => Promise<void>
    forgetPassphrase: () => Promise<void>
    /** `retry` is true after a wrong passphrase. Resolve to null to cancel. */
    promptPassphrase: (retry: boolean) => Promise<{ value: string, remember: boolean }|null>
}

/**
 * Loads a security key stub, asking for its passphrase if it is encrypted
 * (which is what `ssh-keygen -t ed25519-sk` produces unless the passphrase is left empty).
 *
 * Resolves to null when the file is not a security key, so the caller can treat it as
 * an ordinary private key. The key type is readable without the passphrase, so an
 * ordinary encrypted key is never prompted for here.
 * Rejects with a `cancelled` `SecurityKeyError` when the prompt is dismissed.
 */
export async function loadSkStub<K> (hooks: SkStubHooks<K>): Promise<K|null> {
    try {
        return await hooks.parse()
    } catch (e) {
        if (classifySkStubParseError(e) !== 'passphrase-required') {
            return null
        }
    }

    // From here on the file is known to be an encrypted security key,
    // so a parse failure means the passphrase was wrong.
    const unlock = async (passphrase: string): Promise<{ key: K }|null> => {
        try {
            return { key: await hooks.parse(passphrase) }
        } catch {
            return null
        }
    }

    const saved = await hooks.loadSavedPassphrase()
    if (saved !== null) {
        const unlocked = await unlock(saved)
        if (unlocked) {
            return unlocked.key
        }
        await hooks.forgetPassphrase()
    }

    let retry = false
    while (true) {
        const answer = await hooks.promptPassphrase(retry)
        if (!answer) {
            throw new SecurityKeyError('cancelled', 'Passphrase prompt cancelled')
        }
        const unlocked = await unlock(answer.value)
        if (unlocked) {
            if (answer.remember) {
                await hooks.savePassphrase(answer.value)
            }
            return unlocked.key
        }
        retry = true
    }
}

// ---------------------------------------------------------------------------
// SSH wire encoding
// ---------------------------------------------------------------------------

const utf8 = new TextEncoder()
const utf8Decoder = new TextDecoder()

export class SshWriter {
    private chunks: Uint8Array[] = []

    u8 (n: number): this {
        this.chunks.push(Uint8Array.of(n & 0xff))
        return this
    }

    u32 (n: number): this {
        const b = new Uint8Array(4)
        new DataView(b.buffer).setUint32(0, n >>> 0)
        this.chunks.push(b)
        return this
    }

    string (data: Uint8Array|string): this {
        const b = typeof data === 'string' ? utf8.encode(data) : data
        this.u32(b.length)
        this.chunks.push(b)
        return this
    }

    raw (data: Uint8Array): this {
        this.chunks.push(data)
        return this
    }

    finish (): Uint8Array {
        const total = this.chunks.reduce((n, c) => n + c.length, 0)
        const out = new Uint8Array(total)
        let offset = 0
        for (const c of this.chunks) {
            out.set(c, offset)
            offset += c.length
        }
        return out
    }
}

export class SshReader {
    private offset = 0

    // Not a parameter property: the unit tests run in Node's strip-only TypeScript mode
    // eslint-disable-next-line @typescript-eslint/parameter-properties
    private data: Uint8Array

    constructor (data: Uint8Array) {
        this.data = data
    }

    get remaining (): number {
        return this.data.length - this.offset
    }

    u8 (): number {
        this.need(1)
        return this.data[this.offset++]
    }

    u32 (): number {
        this.need(4)
        const v = new DataView(this.data.buffer, this.data.byteOffset + this.offset, 4).getUint32(0)
        this.offset += 4
        return v
    }

    bytes (): Uint8Array {
        const len = this.u32()
        this.need(len)
        const out = this.data.slice(this.offset, this.offset + len)
        this.offset += len
        return out
    }

    string (): string {
        return utf8Decoder.decode(this.bytes())
    }

    private need (n: number): void {
        if (this.remaining < n) {
            throw new SecurityKeyError('protocol', 'Truncated message')
        }
    }
}

// ---------------------------------------------------------------------------
// ssh-sk-helper protocol (see OpenSSH ssh-sk-client.c / ssh-sk-helper.c)
// ---------------------------------------------------------------------------

/** Protocol versions of `ssh-sk-helper`, newest first. A helper rejects other versions. */
export const SK_HELPER_VERSIONS = [5, 4]

const SK_HELPER_ERROR = 0
const SK_HELPER_SIGN = 1

/**
 * The OpenSSH "private key" serialisation of a `sk-*` key (`sshkey_private_serialize`).
 * A security key has no private key material: this is the public key plus the
 * application, flags and key handle.
 */
export function serializeSkKey (publicKeyBlob: Uint8Array, application: string, flags: number, keyHandle: Uint8Array): Uint8Array {
    const pub = new SshReader(publicKeyBlob)
    const type = pub.string()
    const w = new SshWriter().string(type)
    if (type === SK_ED25519) {
        w.string(pub.bytes()) // ed25519 public key
    } else if (type === SK_ECDSA_P256) {
        w.string(pub.bytes()) // curve name
        w.string(pub.bytes()) // EC point
    } else {
        throw new SecurityKeyError('unsupported', `Unsupported security key type ${type}`)
    }
    return w
        .string(application)
        .u8(flags)
        .string(keyHandle)
        .string('') // reserved
        .finish()
}

/** A complete, framed `SSH_SK_HELPER_SIGN` request. */
export function buildHelperSignRequest (
    version: number,
    serializedKey: Uint8Array,
    provider: string,
    data: Uint8Array,
    pin: string|null,
): Uint8Array {
    const body = new SshWriter()
        .u32(SK_HELPER_SIGN)
        .u8(0) // log on stderr
        .u32(0) // log level
        .string(serializedKey)
        .string(provider)
        .string(data)
        .string('') // algorithm: default
        .u32(0) // compat
        .string(pin ?? '')
        .finish()
    // ssh_msg_send: u32 length (including the version byte), u8 version, payload
    return new SshWriter().u32(body.length + 1).u8(version).raw(body).finish()
}

/** SSH_ERR_* codes (ssherr.h) that `ssh-sk-helper` can return, negated. */
const SSH_ERR = {
    INTERNAL_ERROR: 1,
    SYSTEM_ERROR: 24,
    KEY_WRONG_PASSPHRASE: 43,
    CONN_TIMEOUT: 53,
    FEATURE_UNSUPPORTED: 59,
    DEVICE_NOT_FOUND: 60,
    KEY_ALG_UNSUPPORTED: 63,
    KEY_TYPE_UNKNOWN: 14,
} as const

export function helperErrorToSecurityKeyError (code: number, pinWasSent: boolean): SecurityKeyError {
    switch (code) {
        case SSH_ERR.KEY_WRONG_PASSPHRASE:
            // OpenSSH uses this code both for "PIN needed" and "wrong PIN", so after a PIN
            // was sent a wrong PIN is the likely cause but not a certain one.
            return pinWasSent
                ? new SecurityKeyError('pin-invalid', 'The security key did not accept the PIN. Reconnect to try again')
                : new SecurityKeyError('pin-required', 'The security key requires a PIN')
        case SSH_ERR.DEVICE_NOT_FOUND:
            return new SecurityKeyError('no-device', 'No security key found. Plug it in and try again')
        case SSH_ERR.CONN_TIMEOUT:
            return new SecurityKeyError('timeout', 'Timed out waiting for the security key')
        case SSH_ERR.FEATURE_UNSUPPORTED:
        case SSH_ERR.KEY_ALG_UNSUPPORTED:
        case SSH_ERR.KEY_TYPE_UNKNOWN:
            return new SecurityKeyError('unsupported', 'The security key does not support this key type')
        default:
            return new SecurityKeyError('failed', `Security key signing failed (OpenSSH error -${code})`)
    }
}

/**
 * Parses the content of a helper reply frame (what follows the 4-byte length):
 * `u8 version, u32 type, ...`. Returns the SSH signature blob on success.
 */
export function parseHelperSignResponse (frame: Uint8Array, version: number, pinWasSent: boolean): Uint8Array {
    const r = new SshReader(frame)
    const gotVersion = r.u8()
    if (gotVersion !== version) {
        throw new SecurityKeyError('protocol', `ssh-sk-helper speaks protocol ${gotVersion}, expected ${version}`)
    }
    const type = r.u32()
    if (type === SK_HELPER_ERROR) {
        throw helperErrorToSecurityKeyError(r.u32(), pinWasSent)
    }
    if (type !== SK_HELPER_SIGN) {
        throw new SecurityKeyError('protocol', `Unexpected ssh-sk-helper reply type ${type}`)
    }
    const blob = r.bytes()
    if (r.remaining !== 0) {
        throw new SecurityKeyError('protocol', 'Trailing data in ssh-sk-helper reply')
    }
    return blob
}

function concat (...parts: Uint8Array[]): Uint8Array {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
    let offset = 0
    for (const p of parts) {
        out.set(p, offset)
        offset += p.length
    }
    return out
}

function derTLV (tag: number, value: Uint8Array): Uint8Array {
    const len = value.length
    // eslint-disable-next-line no-nested-ternary
    const header = len < 0x80 ? [tag, len] : len < 0x100 ? [tag, 0x81, len] : [tag, 0x82, len >> 8, len & 0xff]
    return concat(Uint8Array.from(header), value)
}

/** `mpint r || mpint s` (as in SSH ECDSA signatures) to an ASN.1 DER `ECDSA-Sig-Value`. */
export function sshEcdsaSignatureToDer (sig: Uint8Array): Uint8Array {
    const r = new SshReader(sig)
    const rBytes = r.bytes()
    const sBytes = r.bytes()
    if (r.remaining !== 0) {
        throw new SecurityKeyError('protocol', 'Trailing data in ECDSA signature')
    }
    const integer = (mpint: Uint8Array): Uint8Array => {
        let start = 0
        while (start < mpint.length - 1 && mpint[start] === 0) {
            start++
        }
        let value = mpint.slice(start)
        if (value.length === 0) {
            value = Uint8Array.of(0)
        }
        if (value[0] & 0x80) {
            const padded = new Uint8Array(value.length + 1)
            padded.set(value, 1)
            value = padded
        }
        return derTLV(0x02, value)
    }
    return derTLV(0x30, concat(integer(rBytes), integer(sBytes)))
}

/**
 * Splits an SSH `sk-*` signature blob
 * (`string alg, string sig, byte flags, uint32 counter`) into a `SkAssertion`.
 * ECDSA's `mpint r, mpint s` is converted to DER, which is what russh expects.
 */
export function assertionFromSignatureBlob (blob: Uint8Array, expectedAlgorithm: string): SkAssertion {
    const r = new SshReader(blob)
    const algorithm = r.string()
    if (algorithm !== expectedAlgorithm) {
        throw new SecurityKeyError('protocol', `Signature algorithm ${algorithm} does not match ${expectedAlgorithm}`)
    }
    const inner = r.bytes()
    const authFlags = r.u8()
    const counter = r.u32()
    if (r.remaining !== 0) {
        throw new SecurityKeyError('protocol', 'Trailing data in signature')
    }
    return {
        signature: algorithm === SK_ECDSA_P256 ? sshEcdsaSignatureToDer(inner) : inner,
        authFlags,
        counter,
    }
}
