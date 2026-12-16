import {windowsArgs} from './windows.js'
import {message} from './messages.js'
import fs from 'node:fs'
import {linuxArgs,macArgs} from './unix.js'

export function createProcessSandbox({dsh,resolve}) {
const {LocalSandboxProvider}=dsh('sandbox-local')
const {workspaceWritableRoots,writableRoots}=dsh('sandbox')
return class ProcessSandbox extends LocalSandboxProvider {
  async confine(argv,policy,signal) {
    signal?.throwIfAborted()
    const state=resolve(policy)
    if (!state) throw new Error(message('full'))
    // Leave the installation's own runner selection, temporary roots and
    // enforcement metadata intact when no custom policy file exists.
    if (!state.offline && state.rules.every(r=>r.implicit) && !state.files.some(p=>fs.existsSync(p))) return super.confine(argv,policy,signal)
    let prefix
    switch(process.platform) {
      case 'linux': prefix=[...linuxArgs(state,workspaceWritableRoots(policy)),'--'];break
      case 'darwin': prefix=macArgs(state,writableRoots(policy));break
      case 'win32':
        return {argv:windowsArgs(state,argv),enforcement:'partial',
          denialSignatures:['Access is denied','UnauthorizedAccessException','拒绝访问'],
          runnerFailureRules:[{fatalSignatures:['custom-sandbox:']}]}
      default: throw new Error(message('unavailable'))
    }
    return {argv:[...prefix,...argv],enforcement:'partial',denialSignatures:['Permission denied','Read-only file system','Operation not permitted'],runnerFailureRules:[{fatalSignatures:['bwrap:','sandbox-exec:']}]}
  }
}
}
