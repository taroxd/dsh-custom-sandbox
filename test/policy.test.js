import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import os from 'node:os'
import {snapshot,filename} from '../src/policy.js'

export function fixture(t) {
  // Exercise precedence independently of aliases in the runner's temp path.
  const home = fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()),'dsh-policy-'))
  t.after(()=>fs.rmSync(home,{recursive:true,force:true}))
  const root = path.join(home,'project')
  const desktop=path.join(home,'.dsh','profiles','desktop')
  const [global,local] = [desktop,path.join(root,'.dsh')].map(dir=>{
    fs.mkdirSync(dir,{recursive:true})
    return path.join(dir,filename)
  })
  const read = (mode='workspace-write',profileDir=desktop)=>snapshot({mode,workspaceRoot:root},{home,profileDir,minimal:[path.join(home,'bin')]})
  return {home,root,global,local,read}
}
const common = '[sandbox.common.filesystem]\n'
const special = '[sandbox.workspace-write.filesystem]\n'
test('default modes, config protection, exact override', t=>{
  const {read,global,local}=fixture(t)
  assert.equal(read().access('x'),'write')
  assert.equal(read('read-only').access('x'),'read')
  assert.equal(read().access('../x'),undefined)
  for(const f of [global,local]) assert.equal(read().access(f),'read')
  fs.writeFileSync(local,special+'"."="write"\n".dsh/'+filename+'"="write"')
  assert.equal(read().access(local),'write')
})
test('secret, scope, source, depth, ties and path boundaries',t=>{
  const {read,global,local}=fixture(t)
  fs.writeFileSync(global, common+'"~"="deny"\n".."="read"\n":minimal"="read"\n"./private"="secret"\n'+special+'"a"="deny"\n"b/x"="deny"')
  fs.writeFileSync(local, common+'"a/x"="write"\n'+special+'"private/x"="write"\n"b"="write"\n"b/y"="read"\n"./b/y"="write"')
  const s=read()
  for(const [p,want] of Object.entries({'../bin':'read','../other':'deny','a/x':'deny','b/x':'write','b/y':'read', 'private/x':'secret','private2/x':'write'})) assert.equal(s.access(p),want,p)
})
test('profile isolation, custom location, shared workspace, no legacy fallback',t=>{
  const {home,read,global,local}=fixture(t)
  fs.writeFileSync(path.join(home,'.dsh',filename),'[invalid legacy file')
  const web=path.join(home,'custom location')
  fs.mkdirSync(web)
  fs.writeFileSync(global,common+'"a"="secret"')
  fs.writeFileSync(local,common+'"b"="secret"')
  assert.equal(read().access('a'),'secret')
  assert.equal(read('workspace-write',web).access('a'),'write')
  fs.writeFileSync(path.join(web,filename),'[sandbox.common.network]\nenabled=false')
  const other=read('workspace-write',web)
  assert.equal(other.offline,true)
  assert.equal(read().offline,false)
  assert.equal(other.access('b'),'secret')
  assert.equal(other.access(path.join(web,filename)),'read')
  assert.equal(other.access(global),undefined)
})
test('per-call refresh and full-access bypass',t=>{
  const {read,global,local}=fixture(t)
  fs.writeFileSync(global,'[sandbox.common.network]\nenabled=false')
  const before=read()
  fs.writeFileSync(local,'[sandbox.workspace-write.network]\nenabled=true')
  assert.equal(read().offline,false)
  assert.equal(before.offline,true)
  for(const bad of ['[broken','[sandbox.danger-full-access]','[sandbox.common.network]\nenabled=1',common+'"."="allow"']) {
    fs.writeFileSync(local,bad)
    assert.throws(()=>read(),/Invalid sandbox/)
    assert.equal(read('danger-full-access'),null)
  }
})
