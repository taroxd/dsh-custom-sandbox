import test from 'node:test'
import assert from 'node:assert/strict'
import {AsyncLocalStorage} from 'node:async_hooks'
import {createFiles} from '../src/files.js'
import {register} from '../src/tools.js'

// Exercise the tool boundary without a DSH installation or host filesystem.
function fixture(language) {
  const active=new AsyncLocalStorage()
  const policy={mode:'workspace-write'}
  const marker=mode=>`[sandbox: file access denied under ${mode} mode]`
  const hint='[sandbox: escalation available]'
  class FsError extends Error {
    constructor(text,code) { super(text); this.code=code }
  }
  class SandboxedFileSystem {
    async resolve(displayPath) { return {displayPath,targetKey:displayPath} }
    async readText() { return 'public' }
  }
  const modules={
    'fs-sandbox':{SandboxedFileSystem}, fs:{FsError},
    sandbox:{sandboxDenialMarker:marker,escalationHintMarker:()=>hint}
  }
  const runtime={active,dsh:key=>modules[key],resolve:()=>({
    ...policy,network:false,offline:true,access:p=>p==='public'?'read':'deny'
  })}
  const files=new (createFiles(runtime))()
  let dispatch,guard
  const ctx={
    sandboxPolicy:{resolve:()=>policy},
    get:()=>({describe:()=>[{ns:'include:locale',value:{preference:language}}]}),
    on:(event,listener)=>{if(event==='tools/execute') dispatch=listener},tools:{guard:listener=>{guard=listener}}
  }
  register(ctx,runtime)
  async function execute(name,path) {
    const target=await files.resolve(path)
    return dispatch({name},async()=>{
      try {
        if (name==='read') return await files.readText(target)
        return await files.checkedTarget(target,policy)
      } catch(error) {
        const text=name==='read'?error.message:`${marker(policy.mode)}\n${hint}`
        return {isError:true,error:{message:text,info:{code:error.code}},content:[{type:'text',text}]}
      }
    })
  }
  return {files,execute,guard,marker,hint}
}

for (const language of ['en','zh']) {
  test(`${language}: a denied read names the file, without a retry hint`,async()=>{
    const {files,execute,guard}=fixture(language)
    const result=await execute('read','blocked.txt')
    assert.equal(result.error.info.code,'FS_SANDBOX_DENIED')
    assert.equal(result.content[0].text,result.error.message)
    assert.match(result.error.message,/blocked\.txt.*\n.*workspace-write/)
    assert.doesNotMatch(result.error.message,/sandbox_permissions|escalation/)
    assert.match(result.error.message,language==='en'?/^cannot read/:/^\p{Script=Han}/u)
    assert.match(guard({name:'web_fetch'}),language==='en'?/^Network/:/^\p{Script=Han}/u)
    assert.equal(await execute('read','public'),'public')
    assert.equal(await files.readText(await files.resolve('blocked.txt')),'public')
  })
  test(`${language}: a mapped edit denial keeps one marker and one hint`,async()=>{
    const {execute,marker,hint}=fixture(language)
    const result=await execute('edit','public')
    const text=result.error.message
    assert.deepEqual(result.content,[{type:'text',text}])
    assert.equal(text.split('\n').length,3)
    assert.match(text,/public/)
    if (language==='en') assert.equal(text,`cannot modify "public"\n${marker('workspace-write')}\n${hint}`)
    else {
      assert.doesNotMatch(text,/cannot modify|file access denied|escalation available/)
      assert.match(text,/sandbox_permissions/)
    }
  })
}
