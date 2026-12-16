import {search} from './search.js'
import {localized,message,withRetryHint} from './messages.js'
const web = new Set(['web_search','web_fetch'])
const files = new Set(['read','read_image','write','edit','apply_patch','glob','grep'])
const commands = new Set(['bash','pwsh'])
// DSH captures declarations before agent/pre-step. Update inherited masks
// before the first step and between steps, including already live agents.
export function maskWeb(ctx,resolve) {
  const masks=new Map()
  function remove(agent) {
    const dispose=masks.get(agent)
    masks.delete(agent)
    dispose?.()
  }
  function refresh(agent) {
    if (!agent) return
    let hide=true
    try { hide=resolve(ctx.sandboxPolicy.resolve({session:agent.session}))?.network===false }
    catch { /* Invalid policy: hide the tools and let dispatch report the error. */ }
    if (!hide) remove(agent)
    else if (!masks.has(agent)) masks.set(agent,agent.ctx.get('tools').restrict({deny:[...web]}))
  }
  ctx.effect(()=>()=>{for(const agent of masks.keys()) remove(agent)})
  ctx.on('agent/created',({agent})=>refresh(agent),{global:true})
  ctx.on('agent/disposed',({agent})=>remove(agent),{global:true})
  ctx.on('session/event',(session,event)=>{
    if (event.type==='turn/start' || event.type==='step/end' || event.type==='sandbox/mode') {
      refresh(ctx.get('agents')?.get(session.id))
    }
  },{global:true})
  for (const agent of ctx.get('agents')?.list() ?? []) refresh(agent)
}

async function approveWeb(ctx,exec) {
  const {agent,name:toolName,callId,signal}=exec
  const approval=ctx.get('approval')
  if (!agent || !approval) throw new Error(message('notApproved'))
  signal?.throwIfAborted()
  const reason=`${message('askNetwork')} ${toolName}: ${JSON.stringify(exec.arguments)}`
  const outcome=await approval.request({agent,toolName,callId,signal,reason})
  signal?.throwIfAborted()
  if (outcome!=='allowed-once') throw new Error(message('notApproved'))
}

export function register(ctx,{active,resolve,dsh}) {
  const policyFor = exec => ctx.sandboxPolicy.resolve({session:exec.agent?.session})
  ctx.tools.guard(exec=>{
    if (!web.has(exec.name)) return
    return localized(ctx,()=>{
      try { if (resolve(policyFor(exec))?.network===false) return message('offline') }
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
    if (web.has(exec.name)) {
      if (state.network===false) throw new Error(message('offline'))
      if (state.network==='ask') await approveWeb(ctx,exec)
      return next()
    }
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
