import path from 'node:path'
import {createRequire} from 'node:module'
import {AsyncLocalStorage} from 'node:async_hooks'
import {snapshot} from './policy.js'
import {message} from './messages.js'

// DSH_PROFILE_DIR and DSH_INSTALL_DIR are exports for children. The Host
// exposes the authoritative values on its own profileContext service.
export function createRuntime({installAnchor,dir}) {
  if (!path.isAbsolute(installAnchor) || !path.isAbsolute(dir)) throw new Error(message('profile'))
  const requireDSH=createRequire(installAnchor)
  const dsh=name=>requireDSH('@deepseek-ai/dsh-'+name)
  const active=new AsyncLocalStorage()
  function resolve(policy) {
    const call=active.getStore()
    if (call && call.policy.workspaceRoot===policy.workspaceRoot && call.policy.mode===policy.mode && call.policy.sessionId===policy.sessionId) return call.state
    return snapshot(policy,{profileDir:dir,minimal:minimal()})
  }
  return {dsh,active,resolve}
}
export function minimal() {
  switch (process.platform) {
    case 'linux': return ['/bin/bash','/lib64/libtinfo.so.6','/lib64/libc.so.6','/lib64/ld-linux-x86-64.so.2']
    case 'darwin': return ['/bin/bash','/usr/lib','/System/Library']
    case 'win32': return [path.join(process.env.SystemRoot,'System32','WindowsPowerShell','v1.0')]
    default: return []
  }
}
export function readable(state,p) {
  return !['deny','secret'].includes(state?.access(p))
}
