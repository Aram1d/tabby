import assert from 'node:assert/strict'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import test from 'node:test'
import { SK_ED25519, SecurityKeyError, SshWriter } from '../src/session/securityKey.ts'
import type { SkSignRequest } from '../src/session/securityKey.ts'
import {
    DARWIN_SYSTEM_SK_HELPER,
    OpenSshHelperDevice,
    checkSkHelperPath,
    findSkHelper,
    skHelperCandidates,
} from '../src/session/skHelperDevice.ts'
import type { SkHelperLookup } from '../src/session/skHelperDevice.ts'

const HOMEBREW_ARM = '/opt/homebrew/opt/openssh/libexec/ssh-sk-helper'
const HOMEBREW_INTEL = '/usr/local/opt/openssh/libexec/ssh-sk-helper'
const ME = 501

const file = (mode = 0o755, uid = 0) => ({ isFile: () => true, mode: 0o100000 | mode, uid })
const directory = { isFile: () => false, mode: 0o40755, uid: 0 }
const folder = (mode = 0o755, uid = 0) => ({ isFile: () => false, mode: 0o40000 | mode, uid })

/** A file system holding only `files`, seen by user `ME`. Ancestors that are not listed are root-owned and not writable. */
function checkIn (platform: string, files: Record<string, ReturnType<typeof file>|typeof directory>) {
    const paths = platform === 'win32' ? path.win32 : path.posix
    const sep = paths.sep
    return (helperPath: string) => checkSkHelperPath(helperPath, platform, p => {
        if (p in files) {
            return files[p]
        }
        const prefix = p.endsWith(sep) ? p : p + sep
        const ancestor = Object.keys(files).some(known => known.startsWith(prefix))
        if (ancestor) {
            return folder()
        }
        throw new Error('ENOENT')
    }, ME)
}

test('looks for Homebrew OpenSSH before the helper that comes with macOS', () => {
    const candidates = skHelperCandidates({}, 'darwin')
    assert.equal(candidates[0], HOMEBREW_ARM)
    assert.equal(candidates.at(-1), DARWIN_SYSTEM_SK_HELPER)

    const find = (...present: string[]) =>
        findSkHelper({}, 'darwin', checkIn('darwin', Object.fromEntries(present.map(p => [p, file(0o755, p.startsWith('/usr/libexec') ? 0 : ME)]))))
    assert.deepEqual(find(HOMEBREW_ARM, HOMEBREW_INTEL, DARWIN_SYSTEM_SK_HELPER), { path: HOMEBREW_ARM })
    assert.deepEqual(find(HOMEBREW_INTEL, DARWIN_SYSTEM_SK_HELPER), { path: HOMEBREW_INTEL })
    assert.deepEqual(find(DARWIN_SYSTEM_SK_HELPER), { path: DARWIN_SYSTEM_SK_HELPER })
})

test('says how to get a helper when there is none', () => {
    const mac = findSkHelper({}, 'darwin', checkIn('darwin', {}))
    assert.equal(mac.path, null)
    assert.match((mac as { error: string }).error, /brew install openssh/)

    const linux = findSkHelper({}, 'linux', checkIn('linux', {}))
    assert.equal(linux.path, null)
    assert.match((linux as { error: string }).error, /SSH_SK_HELPER/)
})

test('uses SSH_SK_HELPER when it is an absolute path to a file', () => {
    const check = checkIn('linux', { '/opt/ssh/ssh-sk-helper': file(), '/usr/lib/openssh/ssh-sk-helper': file() })
    assert.deepEqual(findSkHelper({ SSH_SK_HELPER: '/opt/ssh/ssh-sk-helper' }, 'linux', check), { path: '/opt/ssh/ssh-sk-helper' })

    const windows = checkIn('win32', { 'D:\\tools\\ssh-sk-helper.exe': file() })
    assert.deepEqual(findSkHelper({ SSH_SK_HELPER: 'D:\\tools\\ssh-sk-helper.exe' }, 'win32', windows), { path: 'D:\\tools\\ssh-sk-helper.exe' })
})

test('refuses an SSH_SK_HELPER that is relative, missing or not a file, without falling back', () => {
    const check = checkIn('linux', { '/usr/lib/openssh/ssh-sk-helper': file(), '/opt/ssh': directory })
    const cases: [string, RegExp][] = [
        ['ssh-sk-helper', /not an absolute path/],
        ['./ssh-sk-helper', /not an absolute path/],
        ['/opt/missing/ssh-sk-helper', /does not exist/],
        ['/opt/ssh', /not a file/],
    ]
    for (const [value, reason] of cases) {
        const found = findSkHelper({ SSH_SK_HELPER: value }, 'linux', check)
        assert.equal(found.path, null, value)
        assert.match((found as { error: string }).error, reason)
        assert.ok((found as { error: string }).error.includes(value))
    }
    assert.equal(checkIn('win32', {})('ssh-sk-helper.exe'), 'is not an absolute path')
})

test('refuses batch file helpers on Windows', () => {
    const check = checkIn('win32', { 'C:\\tools\\helper.cmd': file(), 'C:\\tools\\helper.BAT': file() })
    assert.match(check('C:\\tools\\helper.cmd') ?? '', /batch file/)
    assert.match(check('C:\\tools\\helper.BAT') ?? '', /batch file/)
    assert.equal(findSkHelper({ SSH_SK_HELPER: 'C:\\tools\\helper.cmd' }, 'win32', check).path, null)
})

test('refuses helpers another user could have replaced', () => {
    const check = checkIn('darwin', {
        '/mine': file(0o755, ME),
        '/root': file(0o755, 0),
        '/group-writable': file(0o775, ME),
        '/world-writable': file(0o757, 0),
        '/theirs': file(0o755, ME + 1),
    })
    assert.equal(check('/mine'), null)
    assert.equal(check('/root'), null)
    assert.equal(check('/group-writable'), 'is writable by other users')
    assert.equal(check('/world-writable'), 'is writable by other users')
    assert.equal(check('/theirs'), 'is owned by another user')
    // file modes mean nothing of the sort on Windows
    assert.equal(checkIn('win32', { 'C:\\ssh-sk-helper.exe': file(0o777, 7) })('C:\\ssh-sk-helper.exe'), null)
})

test('refuses a helper whose directory another user could replace', () => {
    const helper = '/tmp/evil/ssh-sk-helper'
    const writableParent = checkIn('linux', {
        [helper]: file(),
        '/tmp/evil': folder(0o777, 0),
    })
    assert.equal(writableParent(helper), 'is in a directory writable by other users')

    const ownedByThem = checkIn('linux', {
        '/home/them/bin/ssh-sk-helper': file(),
        '/home/them': folder(0o755, ME + 1),
    })
    assert.equal(ownedByThem('/home/them/bin/ssh-sk-helper'), 'is in a directory owned by another user')

    // Homebrew: the prefix belongs to the current user, and its parents to root
    const homebrew = checkIn('darwin', {
        [HOMEBREW_ARM]: file(0o755, ME),
        '/opt/homebrew': folder(0o755, ME),
        '/opt/homebrew/opt': folder(0o755, ME),
        '/opt/homebrew/opt/openssh': folder(0o755, ME),
        '/opt/homebrew/opt/openssh/libexec': folder(0o755, ME),
    })
    assert.equal(homebrew(HOMEBREW_ARM), null)

    // modes are not consulted on Windows, including for parents
    const windows = checkIn('win32', {
        'C:\\tmp\\ssh-sk-helper.exe': file(),
        'C:\\tmp': folder(0o777, ME + 1),
    })
    assert.equal(windows('C:\\tmp\\ssh-sk-helper.exe'), null)
})

test('skips an unsafe helper for the next one and names it when nothing else is left', () => {
    const unsafe = { [HOMEBREW_ARM]: file(0o755, ME + 1) }
    assert.deepEqual(
        findSkHelper({}, 'darwin', checkIn('darwin', { ...unsafe, [DARWIN_SYSTEM_SK_HELPER]: file() })),
        { path: DARWIN_SYSTEM_SK_HELPER },
    )
    const none = findSkHelper({}, 'darwin', checkIn('darwin', unsafe))
    assert.equal(none.path, null)
    assert.ok((none as { error: string }).error.includes(`${HOMEBREW_ARM} is owned by another user`))
})

// ---------------------------------------------------------------------------
// Running the helper. `node -e` plays ssh-sk-helper.
// ---------------------------------------------------------------------------

const publicKeyBlob = new SshWriter().string(SK_ED25519).string(new Uint8Array(32).fill(7)).string('ssh:').finish()

const request: SkSignRequest = {
    algorithm: SK_ED25519,
    application: 'ssh:',
    flags: 0x01,
    keyHandle: Uint8Array.of(1, 2, 3),
    data: Uint8Array.of(9, 9),
    clientDataHash: new Uint8Array(32),
}

const node: SkHelperLookup = { path: process.execPath }

function nodeHelper (script: string, args: string[] = [], timeoutMs = 20_000): OpenSshHelperDevice {
    return new OpenSshHelperDevice(publicKeyBlob, node, 'internal', timeoutMs, process.platform, ['-e', script, ...args])
}

/** Records its pid in the file given as argument, then waits forever like a helper waiting for a touch. */
const WAIT_FOR_TOUCH = 'require("fs").writeFileSync(process.argv[1], String(process.pid)); setInterval(() => {}, 1000)'

function isRunning (pid: number): boolean {
    try {
        process.kill(pid, 0)
        return true
    } catch {
        return false
    }
}

async function until (condition: () => boolean, what: string): Promise<void> {
    for (let i = 0; i < 200; i++) {
        if (condition()) {
            return
        }
        await new Promise(resolve => setTimeout(resolve, 50))
    }
    assert.fail(`Timed out waiting until ${what}`)
}

/** Runs `body` with a fresh temp file path, and makes sure no fake helper outlives the test. */
async function withPidFile (body: (pidFile: string, pid: () => number) => Promise<void>): Promise<void> {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tabby-sk-'))
    const pidFile = path.join(dir, 'pid')
    const pid = () => Number(fs.readFileSync(pidFile, 'utf8'))
    try {
        await body(pidFile, pid)
    } finally {
        if (fs.existsSync(pidFile) && isRunning(pid())) {
            process.kill(pid())
        }
        fs.rmSync(dir, { recursive: true, force: true })
    }
}

test('signs with the reply of the helper', async () => {
    const blob = new SshWriter().string(SK_ED25519).string(new Uint8Array(64).fill(3)).u8(0x05).u32(42).finish()
    const reply = new SshWriter().u8(5).u32(1).string(blob).finish()
    const frame = new SshWriter().u32(reply.length).raw(reply).finish()
    const device = nodeHelper('process.stdout.write(Buffer.from(process.argv[1], "hex"))', [Buffer.from(frame).toString('hex')])
    const assertion = await device.sign(request, null)
    assert.equal(assertion.signature.length, 64)
    assert.equal(assertion.authFlags, 0x05)
    assert.equal(assertion.counter, 42)
})

test('checks the helper again immediately before spawning it', async () => {
    const device = new OpenSshHelperDevice(publicKeyBlob, { path: 'ssh-sk-helper' }, 'internal', 1000, 'linux')
    await assert.rejects(
        device.sign(request, '1234'),
        (e: SecurityKeyError) => e.code === 'helper-missing' && /ssh-sk-helper \(ssh-sk-helper\) is not an absolute path/.test(e.message),
    )
})

test('reports why there is no helper', async () => {
    const device = new OpenSshHelperDevice(publicKeyBlob, { path: null, error: 'SSH_SK_HELPER (x) is not an absolute path' })
    await assert.rejects(device.sign(request, null), (e: SecurityKeyError) => e.code === 'helper-missing' && e.message.includes('SSH_SK_HELPER (x)'))
})

test('kills a helper that is waiting for a touch when aborted', async () => {
    await withPidFile(async (pidFile, pid) => {
        const abort = new AbortController()
        const signing = nodeHelper(WAIT_FOR_TOUCH, [pidFile]).sign(request, '1234', abort.signal)
        signing.catch(() => null) // asserted below
        await until(() => fs.existsSync(pidFile) && fs.readFileSync(pidFile, 'utf8') !== '', 'the helper runs')
        abort.abort()
        await assert.rejects(signing, (e: SecurityKeyError) => e.code === 'cancelled')
        await until(() => !isRunning(pid()), 'the helper is gone')
    })
})

test('gives up on a helper that never answers', async () => {
    // the helper is killed the same way as on abort; if it were not, this test file would never exit
    const signing = nodeHelper('setInterval(() => {}, 1000)', [], 300).sign(request, null)
    await assert.rejects(signing, (e: SecurityKeyError) => e.code === 'timeout')
})

test('does not start the helper once aborted', async () => {
    await withPidFile(async pidFile => {
        const abort = new AbortController()
        abort.abort()
        await assert.rejects(nodeHelper(WAIT_FOR_TOUCH, [pidFile]).sign(request, null, abort.signal), (e: SecurityKeyError) => e.code === 'cancelled')
        await new Promise(resolve => setTimeout(resolve, 500))
        assert.ok(!fs.existsSync(pidFile))
    })
})

/** A helper that exits without a reply, as a real one does for a protocol version it does not speak. */
class SilentHelper extends OpenSshHelperDevice {
    calls = 0
    onExchange: () => void = () => null

    protected override async exchange (): Promise<Uint8Array|null> {
        this.calls++
        this.onExchange()
        return null
    }
}

test('does not try the next protocol version once aborted', async () => {
    const abort = new AbortController()
    const device = new SilentHelper(publicKeyBlob, node)
    device.onExchange = () => abort.abort()
    await assert.rejects(device.sign(request, null, abort.signal), (e: SecurityKeyError) => e.code === 'cancelled')
    assert.equal(device.calls, 1)

    const unaborted = new SilentHelper(publicKeyBlob, node)
    await assert.rejects(unaborted.sign(request, null), (e: SecurityKeyError) => e.code === 'protocol')
    assert.equal(unaborted.calls, 2)
})

test('says what to do when the helper that comes with macOS fails', async () => {
    const failure = async (helperPath: string, provider = 'internal', platform = 'darwin'): Promise<SecurityKeyError> => {
        const device = new SilentHelper(publicKeyBlob, { path: helperPath }, provider, 1000, platform)
        return device.sign(request, null).then(() => assert.fail('signed'), e => e)
    }
    const system = await failure(DARWIN_SYSTEM_SK_HELPER)
    assert.equal(system.code, 'protocol')
    assert.match(system.message, /rejected protocol version/)
    assert.match(system.message, /brew install openssh/)

    // not when the failure is somebody else's
    assert.doesNotMatch((await failure(HOMEBREW_ARM)).message, /brew/)
    assert.doesNotMatch((await failure(DARWIN_SYSTEM_SK_HELPER, '/usr/local/lib/libsk-libfido2.dylib')).message, /brew/)
    assert.doesNotMatch((await failure(DARWIN_SYSTEM_SK_HELPER, 'internal', 'linux')).message, /brew/)
})
