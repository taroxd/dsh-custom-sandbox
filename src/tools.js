import {search} from './search.js'
import {localized,message,withRetryHint} from './messages.js'
const web = new Set(['web_search','web_fetch'])
const files = new Set(['read','read_image','write','edit','apply_patch','glob','grep'])
const commands = new Set(['bash','pwsh'])
export function register(ctx,{active,resolve,dsh}) {
  const policyFor = exec => ctx.sandboxPolicy.resolve({session:exec.agent?.session})
  ctx.tools.guard(exec=>{
    if (!web.has(exec.name)) return
    return localized(ctx,()=>{
      try { if (resolve(policyFor(exec))?.offline) return message('offline') }
      catch { return message('config') }
    })
  })
  ctx.on('tools/execute',(exec,next)=>localized(ctx,async()=>{
    if (!files.has(exec.name) && !commands.has(exec.name) && !web.has(exec.name)) return next()
    const policy=policyFor(exec)
    const state=resolve(policy)
    if (!state) return next()
    if (exec.host && !web.has(exec.name)) {
      if (state.offline || state.rules.some(rule=>!rule.implicit)) {
        throw new Error(message('remote'))
      }
      return next()
    }
    if (web.has(exec.name) && state.offline) throw new Error(message('offline'))
    return active.run({state,policy},async()=>{
      if (['glob','grep'].includes(exec.name) && state.rules.some(r=>['secret','deny'].includes(r.access))) {
        const cwd=exec.agent ? await ctx.workingDirectory.ensure(exec.agent,exec.signal) : policy.workspaceRoot
        return search(exec,state,cwd,dsh)
      }
      const result=await next()
      const denial=active.getStore()?.denial
      if (!denial || !result?.isError || result.error?.info?.code!=='FS_SANDBOX_DENIED' || result.error.message.includes(denial)) return result
      // DSH replaces mutation errors with a generic marker and an optional
      // retry hint. Restore the path without duplicating the marker.
      const text=withRetryHint(denial,result.error.message,dsh('sandbox').escalationHintMarker('operation'))
      return {...result,error:{...result.error,message:text},content:[{type:'text',text}]}
    })
  }))
}
