import {readable} from './runtime.js'
import {fileDenial} from './messages.js'

export function createFiles({active,dsh,resolve}) {
const {SandboxedFileSystem} = dsh('fs-sandbox')
const {FsError} = dsh('fs')
const {sandboxDenialMarker} = dsh('sandbox')
function denied(target,state=active.getStore().state,write=false) {
  const text=fileDenial(target.displayPath,state.mode,write,sandboxDenialMarker(state.mode))
  const call=active.getStore()
  if (call) call.denial=text
  throw new FsError(text,'FS_SANDBOX_DENIED')
}
function visible(target) {
  const state = active.getStore()?.state
  return !state || (readable(state,target.displayPath) && readable(state,target.targetKey))
}
class PolicyFiles extends SandboxedFileSystem {
  async lstat(input,options,signal) {
    if (active.getStore()?.state) {
      const target=await this.resolve(input,options)
      if (!visible(target)) denied(target)
    }
    return super.lstat(input,options,signal)
  }
  async checkedTarget(target,policy) {
    if (!policy && !active.getStore()) return super.checkedTarget(target,policy)
    policy ??= active.getStore().policy
    const state = resolve(policy)
    if (!state) return target
    const fresh = await this.resolve(target.displayPath)
    const permissions = [fresh.displayPath,fresh.targetKey].map(p=>state.access(p))
    if (permissions.some(access=>access && access!=='write')) denied(fresh,state,true)
    if (permissions.every(access=>access==='write')) return fresh
    return super.checkedTarget(fresh, policy)
  }
  async listDir(target,signal) {
    if (!visible(target)) denied(target)
    return (await super.listDir(target,signal)).filter(entry=>visible(entry.target))
  }
}
// These DSH reads lack a policy argument. Only model tool dispatches populate active.
for (const method of ['stat','readText','streamText','readBytes','readByteRange']) {
  Object.defineProperty(PolicyFiles.prototype,method,{
    value(target,...rest) {
      if (!visible(target)) denied(target)
      return SandboxedFileSystem.prototype[method].call(this,target,...rest)
    }
  })
}
return PolicyFiles
}
