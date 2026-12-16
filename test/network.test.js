import test from 'node:test'
import assert from 'node:assert/strict'
import {AsyncLocalStorage} from 'node:async_hooks'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import {snapshot,filename} from '../src/policy.js'
import {maskWeb,register} from '../src/tools.js'
import {linuxArgs,macArgs} from '../src/unix.js'
import {windowsArgs} from '../src/windows.js'

test('network inheritance, explicit defaults and shell isolation',t=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'network-'))
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}))
  const root=path.join(dir,'project')
  fs.mkdirSync(path.join(root,'.dsh'),{recursive:true})
  const read=()=>snapshot({mode:'workspace-write',workspaceRoot:root},{profileDir:dir})
  assert.equal(read().network,true)
  fs.writeFileSync(path.join(dir,filename),'[sandbox.common.network]\nenabled=false')
  const local=path.join(root,'.dsh',filename)
  assert.equal(read().network,false)
  for (const network of ['ask',true,false]) {
    fs.writeFileSync(local,`[sandbox.workspace-write.network]\nenabled=${JSON.stringify(network)}`)
    const state=read()
    assert.equal(state.network,network)
    assert.equal(state.offline,network!==true)
    assert.equal(linuxArgs(state).includes('--unshare-net'),state.offline)
    assert.equal(macArgs(state)[2].includes('(deny network*)'),state.offline)
    if (process.platform==='win32') assert.equal(windowsArgs(state,['cmd'])[1],state.offline?'offline':'default')
  }
  fs.writeFileSync(local,'[sandbox.workspace-write.network]\nenabled="true"')
  assert.throws(read,/network.enabled/)
  assert.equal(snapshot({mode:'danger-full-access',workspaceRoot:root},{profileDir:dir}),null)
})

test('agent masks refresh independently; stale calls and unanswered requests fail closed',async()=>{
  const handlers={},cleanup=[],requests=[]
  function agent(id,network) {
    const hidden=new Set()
    const tools={restrict({deny}) {
      assert.equal(hidden.size,0)
      for (const name of deny) hidden.add(name)
      return ()=>hidden.clear()
    }}
    return {session:{id,network},ctx:{get:key=>({tools})[key]},hidden}
  }
  const a=agent('a',false), b=agent('b','ask')
  const agents={list:()=>[a],get:id=>id==='a'?a:b}
  let outcome='allowed-once',calls=0
  const approval={async request(req){requests.push(req);return outcome}}
  const ctx={
    get:key=>({agents,approval})[key],effect:fn=>cleanup.push(fn()),
    on:(event,fn)=>{handlers[event]=fn},tools:{guard:fn=>{handlers.guard=fn}},
    sandboxPolicy:{resolve:({session})=>session},
  }
  const resolve=session=>session.full?null:{network:session.network,offline:session.network!==true}
  register(ctx,{active:new AsyncLocalStorage(),resolve})
  maskWeb(ctx,resolve)
  handlers['agent/created']({agent:b})
  assert.deepEqual([...a.hidden].sort(),['web_fetch','web_search'])
  assert.equal(b.hidden.size,0)
  const exec={agent:a,name:'web_fetch',arguments:{url:'https://example.com/'},callId:'one',signal:new AbortController().signal}
  const call=()=>handlers['tools/execute'](exec,async()=>++calls)
  assert.ok(handlers.guard(exec))
  await assert.rejects(call())
  exec.agent=b
  assert.equal(handlers.guard(exec),undefined)
  assert.equal(await call(),1)
  assert.match(requests[0].reason,/example\.com/)
  assert.equal(requests[0].callId,'one')
  exec.name='web_search';exec.arguments={query:'test'}
  for (outcome of ['rejected','unavailable','cancelled',undefined]) await assert.rejects(call())
  assert.equal(requests.length,5)
  assert.equal(calls,1)
  b.session.network=true
  assert.equal(await call(),2)
  assert.equal(requests.length,5)
  b.session.network=false
  handlers['session/event'](b.session,{type:'step/end'})
  assert.equal(b.hidden.size,2)
  a.session.full=true
  handlers['session/event'](a.session,{type:'sandbox/mode'})
  assert.equal(a.hidden.size,0)
  exec.agent=a
  assert.equal(handlers.guard(exec),undefined)
  assert.equal(await call(),3)
  assert.equal(requests.length,5)
  handlers['agent/disposed']({agent:b})
  assert.equal(b.hidden.size,0)
  a.session.full=false
  handlers['session/event'](a.session,{type:'turn/start'})
  assert.equal(a.hidden.size,2)
  await assert.rejects(call())
  cleanup[0]()
  assert.equal(a.hidden.size,0)
})
