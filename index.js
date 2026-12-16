import {createFiles} from './src/files.js'
import {createProcessSandbox} from './src/process.js'
import {maskWeb,register} from './src/tools.js'
import {createRuntime} from './src/runtime.js'
import {localized,message} from './src/messages.js'

export const inject=['profileContext','sandboxPolicy','fs','sandbox','tools','workingDirectory']
export function apply(ctx) {
  return localized(ctx,()=>mount(ctx))
}
function mount(ctx) {
  const runtime=createRuntime(ctx.profileContext)
  // Keep both service identities intact. Never stop the workspace, session or
  // terminal trees just to install, reload or remove a tool policy.
  function attach(service,policyClass,kind) {
    const methods=policyClass.prototype
    const base=Object.getPrototypeOf(methods)
    for (const key of Object.getOwnPropertyNames(methods)) {
      if (key==='constructor') continue
      const previous=Object.getOwnPropertyDescriptor(service,key)
      const original=base[key]
      if (typeof original!=='function' || previous || Object.getPrototypeOf(service)!==base) {
        throw new Error(`${message('provider')}: ${kind}.${key}`)
      }
      ctx.effect(()=>{
        function dispatch(...args) {
          return (runtime.active.getStore() ? methods[key] : original).apply(this,args)
        }
        Object.defineProperty(service,key,{value:dispatch,configurable:true,writable:true})
        return ()=>{
          if (Object.getOwnPropertyDescriptor(service,key)?.value===dispatch) delete service[key]
        }
      })
    }
  }
  attach(ctx.fs,createFiles(runtime),'fs')
  attach(ctx.sandbox,createProcessSandbox(runtime),'sandbox')
  register(ctx,runtime)
  maskWeb(ctx,runtime.resolve)
}
