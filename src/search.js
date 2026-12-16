import {execFile} from 'node:child_process'
import {promisify} from 'node:util'
import {message} from './messages.js'
import path from 'node:path'
import fs from 'node:fs/promises'
import {readable} from './runtime.js'
const run = promisify(execFile)

// Only pass individually checked regular files to rg. Never hand it a directory
// for recursive content search, or generate an unfiltered spill file.
export async function search(exec,state,cwd,dsh) {
  const {resolveRgPath} = dsh('util-ripgrep')
  const {parseGrepMatches,parseGlobArgs,parseGrepArgs} = dsh('tool-fs-search')
  const glob = exec.name==='glob'
  const input = (glob ? parseGlobArgs : parseGrepArgs)(exec.arguments)
  const root = path.resolve(cwd,input.path ?? '.')
  const matches = [], paths = [], queue = [root]
  const items = glob ? paths : matches
  const cap = glob ? 100 : 250
  const binary = glob ? null : await resolveRgPath()
  const pattern = glob ? input.pattern : input.include
  async function inspect(file) {
    const relative = path.relative(root,file).split(path.sep).join('/') || path.basename(file)
    if (pattern && !path.matchesGlob(pattern.includes('/') ? relative : path.basename(file),pattern)) return
    const display = path.relative(cwd,file)
    if (glob) { paths.push(display); return }
    try {
      const result = await run(binary,['--no-config','--json','--no-follow','--max-count',String(cap-matches.length),'--regexp',input.pattern,'--',display],{
        cwd,signal:exec.signal,windowsHide:true,maxBuffer:8*1024*1024,timeout:30000,
        env:{SystemRoot:process.env.SystemRoot,LANG:'C.UTF-8'}
      })
      matches.push(...parseGrepMatches(result.stdout))
    } catch (error) {
      if (error.code!==1) throw new Error(message('search'))
    }
  }
  while (queue.length && items.length<cap) {
    exec.signal.throwIfAborted()
    const p=queue.pop()
    if (!readable(state,p)) continue
    const stat=await fs.lstat(p)
    if (stat.isFile()) await inspect(p)
    else if (stat.isDirectory()) {
      for (const e of await fs.readdir(p,{withFileTypes:true})) {
        if (e.isSymbolicLink() || (e.isDirectory() && ['.git','.hg','.svn'].includes(e.name))) continue
        queue.push(path.join(p,e.name))
      }
    }
  }
  const value = glob ? {root:input.path ?? '.',paths} : {matches}
  const tool = exec.definition
  if (!tool) throw new Error(message('definition'))
  const content = tool.output.render(exec.arguments,value)
  if (items.length>=cap) content.push({type:'text',text:`${message('limit')}: ${cap}`})
  return {isError:false,value,content}
}
