import test from 'node:test'
import assert from 'node:assert/strict'
import {AsyncLocalStorage} from 'node:async_hooks'
import {mkdtemp,mkdir,realpath,rm,symlink,writeFile} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import path from 'node:path'
import {snapshot,filename} from '../src/policy.js'
import {register} from '../src/tools.js'

async function fixture(t) {
  // Avoid macOS /var aliases in the ordinary parent traversal case.
  const root=await mkdtemp(path.join(await realpath(tmpdir()),'search-'))
  t.after(()=>rm(root,{recursive:true,force:true}))
  const cwd=path.join(root,'public')
  await mkdir(cwd)
  await mkdir(path.join(root,'private'))
  await writeFile(path.join(root,'private','hidden'),'hidden')
  await writeFile(path.join(cwd,'visible'),'visible')
  await writeFile(path.join(root,filename),'[sandbox.common.filesystem]\nprivate="secret"\n[sandbox.workspace-write.filesystem]\nblocked="deny"')
  const policy={mode:'workspace-write',workspaceRoot:root}
  const state=snapshot(policy,{profileDir:root})
  const modules={
    'tool-fs-search':{parseGlobArgs:x=>x,parseGrepArgs:x=>x},
    'util-ripgrep':{resolveRgPath:async()=>assert.fail('unexpected filtered grep')}
  }
  let dispatch
  register({
    sandboxPolicy:{resolve:()=>policy},workingDirectory:{ensure:async()=>cwd},
    get:()=>undefined,tools:{guard(){}},
    on:(event,listener)=>{if(event==='tools/execute') dispatch=listener}
  },{active:new AsyncLocalStorage(),resolve:()=>state,dsh:key=>modules[key]})
  function run(name,args,next=()=>assert.fail('unexpected native search')) {
    return dispatch({name,agent:{},arguments:args,signal:new AbortController().signal,
      definition:{output:{render:()=>[]}}},next)
  }
  return {root,cwd,run}
}

for (const name of ['grep','glob']) {
  test(`${name}: unrelated restrictions preserve native values and failures`,async t=>{
    const {run}=await fixture(t)
    const success={isError:false,value:{incomplete:'native diagnostic'}}
    const failure={isError:true,error:{info:{code:'SEARCH_FAILED'}}}
    assert.equal(await run(name,{pattern:'abc'},async()=>success),success)
    assert.equal(await run(name,{pattern:'abc',path:'src'},async()=>failure),failure)
    assert.equal(await run(name,{pattern:'abc',path:'../public'},async()=>success),success)
    const error=new Error('invalid pattern')
    await assert.rejects(run(name,{pattern:'[',path:'visible'},async()=>{throw error}),e=>e===error)
  })
}

test('protected roots, aliases and mixed trees stay filtered',async t=>{
  const {root,cwd,run}=await fixture(t)
  const alias=path.join(cwd,'alias')
  await symlink(root,alias,'junction')
  for (const target of [path.join(root,'private'),path.join(root,'blocked'),alias,path.join(alias,'private')]) {
    const result=await run('glob',{pattern:'*',path:target})
    assert.deepEqual(result.value.paths,[])
  }
  const result=await run('glob',{pattern:'*',path:root})
  assert.ok(result.value.paths.includes('visible'))
  assert.ok(!result.value.paths.some(p=>p.includes('hidden')))
})
