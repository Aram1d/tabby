import assert from 'node:assert/strict'
import test from 'node:test'
import {
    SK_ECDSA_P256,
    SK_ED25519,
    SecurityKeyError,
    SshReader,
    SshWriter,
    assertionFromSignatureBlob,
    buildHelperSignRequest,
    classifySkStubParseError,
    createSignCallback,
    helperErrorToSecurityKeyError,
    isSkAlgorithm,
    loadSkStub,
    parseHelperSignResponse,
    serializeSkKey,
    sshEcdsaSignatureToDer,
} from '../src/session/securityKey.ts'
import type { SkSignRequest, SkStubHooks } from '../src/session/securityKey.ts'

const request: SkSignRequest = {
    algorithm: SK_ED25519,
    application: 'ssh:',
    flags: 0x01,
    keyHandle: Uint8Array.of(1, 2, 3),
    data: Uint8Array.of(9, 9),
    clientDataHash: new Uint8Array(32),
}

const edPublicBlob = new SshWriter().string(SK_ED25519).string(new Uint8Array(32).fill(7)).string('ssh:').finish()

test('recognises sk algorithms', () => {
    assert.ok(isSkAlgorithm(SK_ED25519))
    assert.ok(isSkAlgorithm(SK_ECDSA_P256))
    assert.ok(!isSkAlgorithm('ssh-ed25519'))
})

test('serialises an ed25519-sk key like OpenSSH does', () => {
    const out = new SshReader(serializeSkKey(edPublicBlob, 'ssh:', 0x21, Uint8Array.of(1, 2, 3)))
    assert.equal(out.string(), SK_ED25519)
    assert.deepEqual([...out.bytes()], new Array(32).fill(7))
    assert.equal(out.string(), 'ssh:')
    assert.equal(out.u8(), 0x21)
    assert.deepEqual([...out.bytes()], [1, 2, 3])
    assert.equal(out.bytes().length, 0) // reserved
    assert.equal(out.remaining, 0)
})

test('serialises an ecdsa-sk key with curve and point', () => {
    const blob = new SshWriter().string(SK_ECDSA_P256).string('nistp256').string(new Uint8Array(65).fill(4)).string('ssh:').finish()
    const out = new SshReader(serializeSkKey(blob, 'ssh:', 0, Uint8Array.of(5)))
    assert.equal(out.string(), SK_ECDSA_P256)
    assert.equal(out.string(), 'nistp256')
    assert.equal(out.bytes().length, 65)
    assert.equal(out.string(), 'ssh:')
})

test('rejects non-sk key blobs', () => {
    const blob = new SshWriter().string('ssh-ed25519').string(new Uint8Array(32)).finish()
    assert.throws(() => serializeSkKey(blob, 'ssh:', 0, new Uint8Array()), (e: SecurityKeyError) => e.code === 'unsupported')
})

test('frames the helper sign request', () => {
    const key = serializeSkKey(edPublicBlob, 'ssh:', 0, Uint8Array.of(1))
    const frame = buildHelperSignRequest(4, key, 'internal', Uint8Array.of(0xaa, 0xbb), '1234')
    const r = new SshReader(frame)
    assert.equal(r.u32(), frame.length - 4)
    assert.equal(r.u8(), 4) // version
    assert.equal(r.u32(), 1) // SIGN
    assert.equal(r.u8(), 0) // log on stderr
    assert.equal(r.u32(), 0) // log level
    assert.deepEqual([...r.bytes()], [...key])
    assert.equal(r.string(), 'internal')
    assert.deepEqual([...r.bytes()], [0xaa, 0xbb])
    assert.equal(r.string(), '') // alg
    assert.equal(r.u32(), 0) // compat
    assert.equal(r.string(), '1234')
    assert.equal(r.remaining, 0)
})

test('maps helper error codes', () => {
    assert.equal(helperErrorToSecurityKeyError(43, false).code, 'pin-required')
    assert.equal(helperErrorToSecurityKeyError(43, true).code, 'pin-invalid')
    // the helper uses one code for "PIN needed" and "wrong PIN": do not claim it was wrong
    assert.doesNotMatch(helperErrorToSecurityKeyError(43, true).message, /incorrect|wrong/i)
    assert.equal(helperErrorToSecurityKeyError(60, false).code, 'no-device')
    assert.equal(helperErrorToSecurityKeyError(59, false).code, 'unsupported')
    assert.equal(helperErrorToSecurityKeyError(1, false).code, 'failed')
})

const sigBlob = (alg: string, inner: Uint8Array, flags: number, counter: number) =>
    new SshWriter().string(alg).string(inner).u8(flags).u32(counter).finish()

test('parses a successful helper reply', () => {
    const blob = sigBlob(SK_ED25519, new Uint8Array(64).fill(3), 0x05, 42)
    const reply = new SshWriter().u8(4).u32(1).string(blob).finish()
    const assertion = assertionFromSignatureBlob(parseHelperSignResponse(reply, 4, false), SK_ED25519)
    assert.equal(assertion.signature.length, 64)
    assert.equal(assertion.authFlags, 0x05)
    assert.equal(assertion.counter, 42)
})

test('turns a helper error reply into SecurityKeyError', () => {
    const reply = new SshWriter().u8(4).u32(0).u32(60).finish()
    assert.throws(() => parseHelperSignResponse(reply, 4, false), (e: SecurityKeyError) => e.code === 'no-device')
})

test('detects protocol version and algorithm mismatches', () => {
    const reply = new SshWriter().u8(5).u32(0).u32(60).finish()
    assert.throws(() => parseHelperSignResponse(reply, 4, false), (e: SecurityKeyError) => e.code === 'protocol')
    const blob = sigBlob(SK_ECDSA_P256, new Uint8Array(), 0, 0)
    assert.throws(() => assertionFromSignatureBlob(blob, SK_ED25519), (e: SecurityKeyError) => e.code === 'protocol')
})

test('converts an SSH ECDSA signature to DER', () => {
    const r = Uint8Array.of(0x00, 0x80, 0x01) // mpint with sign padding
    const s = Uint8Array.of(0x7f)
    const sig = new SshWriter().string(r).string(s).finish()
    assert.deepEqual([...sshEcdsaSignatureToDer(sig)], [
        0x30, 0x08,
        0x02, 0x03, 0x00, 0x80, 0x01,
        0x02, 0x01, 0x7f,
    ])
})

test('DER conversion strips redundant zeros and pads high bits', () => {
    const r = Uint8Array.of(0x00, 0x00, 0x01)
    const s = Uint8Array.of(0xff)
    const sig = new SshWriter().string(r).string(s).finish()
    assert.deepEqual([...sshEcdsaSignatureToDer(sig)], [
        0x30, 0x07,
        0x02, 0x01, 0x01,
        0x02, 0x02, 0x00, 0xff,
    ])
})

test('ecdsa assertions carry a DER signature', () => {
    const inner = new SshWriter().string(Uint8Array.of(1)).string(Uint8Array.of(2)).finish()
    const a = assertionFromSignatureBlob(sigBlob(SK_ECDSA_P256, inner, 1, 7), SK_ECDSA_P256)
    assert.deepEqual([...a.signature], [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02])
})

const assertion = { signature: new Uint8Array(64), authFlags: 5, counter: 1 }

test('sign callback prompts once for a PIN and signs with it', async () => {
    const pins: (string|null)[] = []
    let prompts = 0
    let touches = 0
    const callback = createSignCallback(
        {
            async sign (_request, pin) {
                pins.push(pin)
                if (pin === null) {
                    throw new SecurityKeyError('pin-required', 'pin')
                }
                return assertion
            },
        },
        {
            notifyTouch: () => touches++,
            promptPin: async () => {
                prompts++
                return 'good'
            },
        },
    )
    const result = await callback(request)
    assert.equal(result.counter, 1)
    assert.deepEqual(pins, [null, 'good'])
    assert.equal(prompts, 1)
    assert.equal(touches, 2)
})

test('sign callback cancels when the PIN prompt is dismissed', async () => {
    const callback = createSignCallback(
        { sign: async () => { throw new SecurityKeyError('pin-required', 'pin') } },
        { notifyTouch: () => null, promptPin: async () => null },
    )
    await assert.rejects(callback(request), (e: SecurityKeyError) => e.code === 'cancelled')
})

test('sign callback sends at most one PIN and propagates other errors', async () => {
    const pins: (string|null)[] = []
    let prompts = 0
    const wrongPin = createSignCallback(
        {
            async sign (_request, pin) {
                pins.push(pin)
                throw pin === null ? new SecurityKeyError('pin-required', 'pin') : new SecurityKeyError('pin-invalid', 'bad')
            },
        },
        { notifyTouch: () => null, promptPin: async () => { prompts++; return 'x' } },
    )
    await assert.rejects(wrongPin(request), (e: SecurityKeyError) => e.code === 'pin-invalid')
    assert.deepEqual(pins, [null, 'x'])
    assert.equal(prompts, 1)

    const noDevice = createSignCallback(
        { sign: async () => { throw new SecurityKeyError('no-device', 'none') } },
        { notifyTouch: () => null, promptPin: async () => 'x' },
    )
    await assert.rejects(noDevice(request), (e: SecurityKeyError) => e.code === 'no-device')
})

const isAborted = (e: SecurityKeyError) => e.code === 'cancelled' && /aborted/.test(e.message)

test('sign callback does nothing once aborted', async () => {
    const abort = new AbortController()
    abort.abort()
    let calls = 0
    const callback = createSignCallback(
        { sign: async () => { calls++; return assertion } },
        { notifyTouch: () => calls++, promptPin: async () => { calls++; return 'x' } },
        abort.signal,
    )
    await assert.rejects(callback(request), isAborted)
    assert.equal(calls, 0)
})

test('sign callback hands the abort signal to the device', async () => {
    const abort = new AbortController()
    let seen: AbortSignal|undefined
    const callback = createSignCallback(
        { sign: async (_request, _pin, signal) => { seen = signal; return assertion } },
        { notifyTouch: () => null, promptPin: async () => null },
        abort.signal,
    )
    await callback(request)
    assert.equal(seen, abort.signal)
})

test('sign callback does not ask for a PIN after an abort', async () => {
    const abort = new AbortController()
    let prompts = 0
    const callback = createSignCallback(
        { sign: async () => { abort.abort(); throw new SecurityKeyError('pin-required', 'pin') } },
        { notifyTouch: () => null, promptPin: async () => { prompts++; return 'x' } },
        abort.signal,
    )
    await assert.rejects(callback(request), isAborted)
    assert.equal(prompts, 0)
})

test('sign callback does not use a PIN entered while aborting', async () => {
    const abort = new AbortController()
    const pins: (string|null)[] = []
    const callback = createSignCallback(
        { sign: async (_request, pin) => { pins.push(pin); throw new SecurityKeyError('pin-required', 'pin') } },
        { notifyTouch: () => null, promptPin: async () => { abort.abort(); return '1234' } },
        abort.signal,
    )
    await assert.rejects(callback(request), isAborted)
    assert.deepEqual(pins, [null])
})

test('sign callback discards an assertion that arrives after an abort', async () => {
    const abort = new AbortController()
    const callback = createSignCallback(
        { sign: async () => { abort.abort(); return assertion } },
        { notifyTouch: () => null, promptPin: async () => null },
        abort.signal,
    )
    await assert.rejects(callback(request), isAborted)
})

test('classifies security key parse errors', () => {
    assert.equal(classifySkStubParseError(new Error('SkKey(PassphraseRequired)')), 'passphrase-required')
    assert.equal(classifySkStubParseError(new Error('SkKey(NotSecurityKey(Ed25519))')), 'not-security-key')
    assert.equal(classifySkStubParseError(new Error('SkKey(Key(Crypto))')), 'other')
    assert.equal(classifySkStubParseError('SkKey(PassphraseRequired)'), 'passphrase-required')
    assert.equal(classifySkStubParseError(undefined), 'other')
})

/** A stub encrypted with `passphrase` (or not encrypted), and a record of what `loadSkStub` did with it. */
function stubHooks (options: { passphrase?: string, saved?: string, answers?: ({ value: string, remember: boolean }|null)[], firstError?: string }) {
    const log = { parsed: [] as (string|undefined)[], prompts: [] as boolean[], saved: [] as string[], forgotten: 0 }
    const answers = [...options.answers ?? []]
    const hooks: SkStubHooks<string> = {
        parse: async passphrase => {
            log.parsed.push(passphrase)
            if (options.firstError) {
                throw new Error(options.firstError)
            }
            if (options.passphrase === undefined || passphrase === options.passphrase) {
                return 'KEY'
            }
            throw new Error(passphrase === undefined ? 'SkKey(PassphraseRequired)' : 'SkKey(Key(Crypto))')
        },
        loadSavedPassphrase: async () => options.saved ?? null,
        savePassphrase: async passphrase => { log.saved.push(passphrase) },
        forgetPassphrase: async () => { log.forgotten++ },
        promptPassphrase: async retry => {
            log.prompts.push(retry)
            return answers.shift() ?? null
        },
    }
    return { hooks, log }
}

test('loads an unencrypted stub without prompting', async () => {
    const { hooks, log } = stubHooks({})
    assert.equal(await loadSkStub(hooks), 'KEY')
    assert.deepEqual(log, { parsed: [undefined], prompts: [], saved: [], forgotten: 0 })
})

test('leaves keys that are not security keys to the ordinary key path', async () => {
    // an ordinary key (encrypted or not), then a file that is not an OpenSSH key at all
    for (const firstError of ['SkKey(NotSecurityKey(Ed25519))', 'SkKey(Key(Encoding(Pem(..))))']) {
        const { hooks, log } = stubHooks({ firstError, saved: 'saved' })
        assert.equal(await loadSkStub(hooks), null)
        assert.deepEqual(log, { parsed: [undefined], prompts: [], saved: [], forgotten: 0 })
    }
})

test('unlocks an encrypted stub with the saved passphrase', async () => {
    const { hooks, log } = stubHooks({ passphrase: 'secret', saved: 'secret' })
    assert.equal(await loadSkStub(hooks), 'KEY')
    assert.deepEqual(log, { parsed: [undefined, 'secret'], prompts: [], saved: [], forgotten: 0 })
})

test('forgets a saved passphrase that no longer works and prompts', async () => {
    const { hooks, log } = stubHooks({ passphrase: 'secret', saved: 'old', answers: [{ value: 'secret', remember: false }] })
    assert.equal(await loadSkStub(hooks), 'KEY')
    assert.deepEqual(log, { parsed: [undefined, 'old', 'secret'], prompts: [false], saved: [], forgotten: 1 })
})

test('asks again after a wrong passphrase and saves only the one that worked', async () => {
    const { hooks, log } = stubHooks({
        passphrase: 'secret',
        answers: [{ value: 'wrong', remember: true }, { value: 'secret', remember: true }],
    })
    assert.equal(await loadSkStub(hooks), 'KEY')
    assert.deepEqual(log, { parsed: [undefined, 'wrong', 'secret'], prompts: [false, true], saved: ['secret'], forgotten: 0 })
})

test('dismissing the passphrase prompt rejects instead of falling through', async () => {
    const { hooks, log } = stubHooks({ passphrase: 'secret' })
    await assert.rejects(loadSkStub(hooks), (e: SecurityKeyError) => e.code === 'cancelled')
    assert.deepEqual(log.prompts, [false])
})
