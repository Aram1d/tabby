import { spawn } from 'node:child_process'
import * as fs from 'node:fs'
import * as path from 'node:path'
import {
    SK_HELPER_VERSIONS,
    SecurityKeyError,
    abortedError,
    assertionFromSignatureBlob,
    buildHelperSignRequest,
    parseHelperSignResponse,
    serializeSkKey,
    type SecurityKeyDevice,
    type SecurityKeyErrorCode,
    type SkAssertion,
    type SkSignRequest,
} from './securityKey'

/** How long we wait for a touch (and PIN entry in the OS dialog) before giving up. */
const SIGN_TIMEOUT_MS = 2 * 60 * 1000

/** The helper that comes with macOS. Tried last: it is usually built without FIDO2 support. */
export const DARWIN_SYSTEM_SK_HELPER = '/usr/libexec/ssh-sk-helper'

const HELPER_NOT_FOUND = 'does not exist'

export type SkHelperLookup = { path: string } | { path: null, error: string }

type HelperStat = (helperPath: string) => { isFile: () => boolean, mode: number, uid: number }

function statOrNull (stat: HelperStat, helperPath: string): ReturnType<HelperStat>|null {
    try {
        return stat(helperPath)
    } catch {
        return null
    }
}

/** Where `ssh-sk-helper` is looked for when `SSH_SK_HELPER` is not set, best first. */
export function skHelperCandidates (env: Record<string, string|undefined> = process.env, platform: string = process.platform): string[] {
    if (platform === 'win32') {
        return [
            path.win32.join(env.SystemRoot ?? 'C:\\Windows', 'System32', 'OpenSSH', 'ssh-sk-helper.exe'),
            path.win32.join(env.ProgramFiles ?? 'C:\\Program Files', 'OpenSSH', 'ssh-sk-helper.exe'),
        ]
    }
    if (platform === 'darwin') {
        return [
            // Homebrew keeps libexec inside the formula: it is not linked into the prefix
            '/opt/homebrew/opt/openssh/libexec/ssh-sk-helper',
            '/usr/local/opt/openssh/libexec/ssh-sk-helper',
            '/usr/local/libexec/ssh-sk-helper',
            DARWIN_SYSTEM_SK_HELPER,
        ]
    }
    return [
        '/usr/lib/openssh/ssh-sk-helper',
        '/usr/libexec/openssh/ssh-sk-helper',
        '/usr/lib/ssh/ssh-sk-helper',
        '/usr/libexec/ssh-sk-helper',
    ]
}

/**
 * The helper is handed the FIDO2 PIN, so it has to be a program nobody else could have
 * replaced. Returns why `helperPath` cannot be used, or null if it can.
 *
 * A file owned by the current user is accepted (that is what Homebrew installs): whoever
 * can write as this user can already change Tabby itself. What is refused is a file or
 * parent directory that another unprivileged user owns or can write to, and anything
 * that needs a shell to run. The spawn that carries the PIN checks again: the lookup
 * can be much earlier than that.
 */
export function checkSkHelperPath (
    helperPath: string,
    platform: string = process.platform,
    stat: HelperStat = p => fs.statSync(p),
    uid: number|undefined = process.getuid?.(),
): string|null {
    const windows = platform === 'win32'
    const paths = windows ? path.win32 : path.posix
    if (!paths.isAbsolute(helperPath)) {
        return 'is not an absolute path'
    }
    if (windows && /\.(cmd|bat)$/i.test(helperPath)) {
        return 'is a batch file, which can only run through a shell'
    }
    const stats = statOrNull(stat, helperPath)
    if (!stats) {
        return HELPER_NOT_FOUND
    }
    if (!stats.isFile()) {
        return 'is not a file'
    }
    if (!windows) {
        const fileProblem = ownershipProblem(stats, uid)
        if (fileProblem) {
            return fileProblem === 'writable' ? 'is writable by other users' : 'is owned by another user'
        }
        // A writable parent can be renamed out from under a safe file, so the
        // path that is about to be executed has to be safe all the way up.
        let dir = paths.dirname(helperPath)
        while (true) {
            const parent = statOrNull(stat, dir)
            if (!parent) {
                return 'is in a directory that does not exist'
            }
            if (parent.isFile()) {
                return 'is in a path that is not a directory'
            }
            const problem = ownershipProblem(parent, uid)
            if (problem === 'writable') {
                return 'is in a directory writable by other users'
            }
            if (problem === 'other-user') {
                return 'is in a directory owned by another user'
            }
            const next = paths.dirname(dir)
            if (next === dir) {
                break
            }
            dir = next
        }
    }
    return null
}

function ownershipProblem (
    stats: { mode: number, uid: number },
    uid: number|undefined,
): 'writable'|'other-user'|null {
    if (stats.mode & 0o022) {
        return 'writable'
    }
    if (stats.uid !== 0 && uid !== undefined && stats.uid !== uid) {
        return 'other-user'
    }
    return null
}

export function findSkHelper (
    env: Record<string, string|undefined> = process.env,
    platform: string = process.platform,
    check: (helperPath: string) => string|null = p => checkSkHelperPath(p, platform),
): SkHelperLookup {
    if (env.SSH_SK_HELPER) {
        // An explicit choice is used or refused, never silently replaced by another helper
        const problem = check(env.SSH_SK_HELPER)
        return problem
            ? { path: null, error: `SSH_SK_HELPER (${env.SSH_SK_HELPER}) ${problem}` }
            : { path: env.SSH_SK_HELPER }
    }
    const refused: string[] = []
    for (const candidate of skHelperCandidates(env, platform)) {
        const problem = check(candidate)
        if (!problem) {
            return { path: candidate }
        }
        if (problem !== HELPER_NOT_FOUND) {
            refused.push(`${candidate} ${problem}`)
        }
    }
    const advice = platform === 'darwin'
        ? 'Install OpenSSH with Homebrew (brew install openssh) or set SSH_SK_HELPER.'
        : 'Install OpenSSH 8.2+ with FIDO support or set SSH_SK_HELPER.'
    const ignored = refused.length ? ` Not used: ${refused.join('; ')}.` : ''
    return { path: null, error: `OpenSSH ssh-sk-helper was not found. ${advice}${ignored}` }
}

/**
 * Signs with a FIDO2 key by running OpenSSH's own `ssh-sk-helper`.
 * No ssh-agent is involved: the helper talks to the key directly
 * (via `webauthn.dll` on Windows, so no administrator rights are needed).
 */
export class OpenSshHelperDevice implements SecurityKeyDevice {
    constructor (
        private publicKeyBlob: Uint8Array,
        private helper: SkHelperLookup = findSkHelper(),
        private provider: string = process.env.SSH_SK_PROVIDER ?? 'internal',
        private timeoutMs = SIGN_TIMEOUT_MS,
        private platform: string = process.platform,
        private helperArgs: string[] = [],
    ) { }

    async sign (request: SkSignRequest, pin: string|null, signal?: AbortSignal): Promise<SkAssertion> {
        const helper = this.helper
        if (helper.path === null) {
            throw new SecurityKeyError('helper-missing', helper.error)
        }
        try {
            return await this.signWith(helper.path, request, pin, signal)
        } catch (e) {
            throw this.explain(e, helper.path)
        }
    }

    /** Sends one framed request, returns the content of the reply frame or null if there was none. */
    protected exchange (helperPath: string, request: Uint8Array, signal?: AbortSignal): Promise<Uint8Array|null> {
        return new Promise((resolve, reject) => {
            if (signal?.aborted) {
                reject(abortedError())
                return
            }
            const problem = checkSkHelperPath(helperPath, this.platform)
            if (problem) {
                reject(new SecurityKeyError('helper-missing', `ssh-sk-helper (${helperPath}) ${problem}`))
                return
            }
            // Never through a shell: the request carries the PIN.
            // windowsHide matters on Windows. Node sets SW_HIDE and, because stdin and stdout
            // are pipes rather than inherited console handles, CREATE_NO_WINDOW, so the helper
            // gets no console. Its Windows Security dialog is not that console: libfido2 parents
            // webauthn.dll's dialog to GetForegroundWindow (then GetTopWindow), so hiding the
            // helper's console does not hide the touch/PIN prompt.
            const child = spawn(helperPath, this.helperArgs, {
                stdio: ['pipe', 'pipe', 'ignore'],
                windowsHide: true,
            })
            const out: Buffer[] = []
            let settled = false
            let timer: ReturnType<typeof setTimeout>|null = null
            let onAbort: (() => void)|null = null
            const finish = (fn: () => void) => {
                if (!settled) {
                    settled = true
                    if (timer) {
                        clearTimeout(timer)
                    }
                    if (onAbort) {
                        signal?.removeEventListener('abort', onAbort)
                    }
                    fn()
                }
            }
            // The helper must not outlive the wait: a touch after that would still be answered
            const stop = (error: SecurityKeyError) => {
                child.kill()
                finish(() => reject(error))
            }
            timer = setTimeout(() => stop(new SecurityKeyError('timeout', 'Timed out waiting for the security key')), this.timeoutMs)
            onAbort = () => stop(abortedError())
            signal?.addEventListener('abort', onAbort, { once: true })

            child.on('error', err => finish(() => reject(new SecurityKeyError('helper-missing', `Cannot run ssh-sk-helper: ${err.message}`))))
            child.stdout.on('data', chunk => out.push(chunk))
            child.stdin.on('error', () => null) // helper may exit before reading everything
            child.on('close', () => finish(() => {
                const all = Buffer.concat(out)
                const len = all.length >= 4 ? all.readUInt32BE(0) : -1
                if (len < 0 || all.length < 4 + len) {
                    resolve(null)
                } else {
                    resolve(new Uint8Array(all.subarray(4, 4 + len)))
                }
            }))
            child.stdin.end(Buffer.from(request))
        })
    }

    private async signWith (helperPath: string, request: SkSignRequest, pin: string|null, signal?: AbortSignal): Promise<SkAssertion> {
        const key = serializeSkKey(this.publicKeyBlob, request.application, request.flags, request.keyHandle)
        let lastError: SecurityKeyError|null = null
        for (const version of SK_HELPER_VERSIONS) {
            if (signal?.aborted) {
                throw abortedError()
            }
            const frame = buildHelperSignRequest(version, key, this.provider, request.data, pin)
            const reply = await this.exchange(helperPath, frame, signal)
            if (!reply) {
                // helpers exit silently on a protocol version they do not speak
                lastError = new SecurityKeyError('protocol', `ssh-sk-helper rejected protocol version ${version}`)
                continue
            }
            const blob = this.parseReply(reply, version, pin)
            return assertionFromSignatureBlob(blob, request.algorithm)
        }
        throw lastError ?? new SecurityKeyError('protocol', 'No reply from ssh-sk-helper')
    }

    private parseReply (reply: Uint8Array, version: number, pin: string|null): Uint8Array {
        try {
            return parseHelperSignResponse(reply, version, pin !== null)
        } catch (e) {
            if (this.platform === 'win32' && e instanceof SecurityKeyError && (e.code === 'pin-required' || e.code === 'pin-invalid')) {
                // The Windows helper collects PIN and touch in its own Windows Security dialog and
                // reports a missing key, a cancelled dialog and a wrong PIN with the same code.
                throw new SecurityKeyError('failed', 'Windows Security could not use the key: it is not plugged in, the PIN was wrong or the prompt was cancelled')
            }
            throw e
        }
    }

    /** Says what to do about a failure that is most likely the macOS helper lacking FIDO2 support. */
    private explain (e: unknown, helperPath: string): unknown {
        const unexplained: SecurityKeyErrorCode[] = ['failed', 'unsupported', 'protocol']
        if (
            e instanceof SecurityKeyError && unexplained.includes(e.code) &&
            this.platform === 'darwin' && helperPath === DARWIN_SYSTEM_SK_HELPER && this.provider === 'internal'
        ) {
            return new SecurityKeyError(
                e.code,
                `${e.message}. ${DARWIN_SYSTEM_SK_HELPER} comes with macOS and is usually built without FIDO2 support: ` +
                'install OpenSSH with Homebrew (brew install openssh) or set SSH_SK_HELPER',
            )
        }
        return e
    }
}
