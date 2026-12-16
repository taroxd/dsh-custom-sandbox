import fs from 'node:fs'
import path from 'node:path'
import {fileURLToPath} from 'node:url'
import {canonical, contains} from './policy.js'
import {message} from './messages.js'

const runner = fileURLToPath(new URL('../native/sandbox-x64.exe',import.meta.url))
const allowed = a => a==='write' || a==='read'
const same = (a,b) => path.relative(a,b)===''

// AppContainer package denies did not cancel inherited grants in the Windows
// fixture. Split mixed trees before granting: neither blocklists nor broad
// parent grants can enforce a more restrictive descendant.
export function windowsGrants(state) {
  const grants=[]
  const roots=[]
  for (const r of state.rules) {
    const base=canonical(r.base)
    if (roots.some(other=>same(other,base))) continue
    if (r.implicit && !contains(state.workspace,base) && !state.rules.some(rule=>!rule.implicit && contains(rule.base,base))) continue
    roots.push(base)
  }
  roots.sort((a,b)=>a.length-b.length)
  const boundaries=[]
  for(const p of roots) {
    const access=state.lookup(p)?.access
    const parent=boundaries.findLast(b=>contains(b.path,p))
    if (parent?.access!==access) boundaries.push({path:p,access})
  }
  function grant(p,access) {
    const info=fs.lstatSync(p,{throwIfNoEntry:false})
    if (!info || info.isSymbolicLink() || !allowed(access)) return
    if (p===path.parse(p).root) throw new Error(message('drive'))
    // System binaries are already readable to AppContainer. Do not edit Windows ACLs.
    if (process.env.SystemRoot && contains(process.env.SystemRoot,p)) {
      if (access==='read') return
      throw new Error(message('system'))
    }
    const split=info.isDirectory() && boundaries.some(b=>!same(p,b.path) && contains(p,b.path))
    grants.push(split ? access+'-self' : access,p)
    if (!split) return
    for (const child of fs.readdirSync(p,{withFileTypes:true})) {
      if (child.isSymbolicLink()) continue
      const entry=path.join(p,child.name)
      if (boundaries.some(b=>same(entry,b.path))) continue
      grant(entry,access)
    }
  }
  for (const boundary of boundaries) grant(boundary.path,boundary.access)
  // Install all descendant grants first. Shallow parent grants are last in,
  // first out so ordinary ACL propagation never turns them into tree grants.
  const ordered=[]
  for(let i=0;i<grants.length;i+=2) ordered.push([grants[i],grants[i+1]])
  return ordered.sort((a,b)=>b[1].length-a[1].length).flat()
}

// Windows PowerShell 5 can abort drive discovery on an inaccessible mapped
// drive. Acknowledge recovery only after the provider can resolve the cwd.
export function shellArgs(argv) {
  if (!/^(?:pwsh|powershell)(?:\.exe)?$/i.test(path.basename(argv[0])) || argv.at(-2)?.toLowerCase()!=='-command') return argv
  const prefix = `if (-not $PWD.Path) {
    if (-not (Get-Command New-PSDrive -ErrorAction SilentlyContinue)) {
      Import-Module ($PSHOME+'\\Modules\\Microsoft.PowerShell.Management\\Microsoft.PowerShell.Management.psd1') -ErrorAction Stop
    }
    $null = New-PSDrive -Name Session -PSProvider FileSystem -Root ('FileSystem::'+[Environment]::CurrentDirectory) -Scope Global -ErrorAction Stop
    Set-Location -LiteralPath 'Session:\\' -ErrorAction Stop
    [Console]::Error.WriteLine('DSH:cwd-restored')
  } else { [Console]::Error.WriteLine('DSH:cwd-ready') }; `
  return [...argv.slice(0,-1),prefix + argv.at(-1)]
}

export function windowsArgs(state,argv) {
  if (process.arch!=='x64' && process.arch!=='arm64') throw new Error(message('arch'))
  const shell=shellArgs(argv)
  const args=[runner,state.offline?'offline':'default',...windowsGrants(state),shell===argv?'--':'--powershell',...shell]
  if (args.reduce((n,x)=>n+x.length+3,0)>32766) throw new Error(message('length'))
  return args
}
