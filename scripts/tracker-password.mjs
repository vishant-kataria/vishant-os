import {createInterface} from 'node:readline/promises';
import {Writable} from 'node:stream';
import {readFile,writeFile,lstat} from 'node:fs/promises';
import {createVerifier} from '../server/auth/verifier.mjs';

if (!process.stdin.isTTY || !process.stdout.isTTY) throw Error('Run in an interactive terminal.');
const rl=createInterface({input:process.stdin,terminal:true,historySize:0,
  output:new Writable({write(chunk,encoding,done){done();}})});
let closing=false;
function closePrompt(){
  if (closing) return;
  closing=true;
  rl.close();
}
rl.on('error',error=>{
  // Windows ConPTY can deny the final console reset after input is complete.
  if (!closing || error.syscall!=='setRawMode' || error.code!=='EPERM') throw error;
});
rl.on('SIGINT',()=>{closePrompt(); process.exit(1);});
async function prompt(message) {
  process.stdout.write(message);
  const value=await rl.question('');
  console.log();
  return value;
}
async function setup(){
  const password=await prompt('New tracker password (15–200 characters, hidden): ');
  if (password.trim().length<15 || password.length>200) throw Error('Use 15–200 characters.');
  if (password!==await prompt('Confirm password (hidden): ')) throw Error('Passwords do not match.');
  closePrompt();
  const hash=await createVerifier(password);
  const file=new URL('../.env.local',import.meta.url);
  const stat=await lstat(file).catch(e=>{if(e.code!=='ENOENT') throw e;});
  if (stat && !stat.isFile()) throw Error('Expected a regular .env.local file.');
  const env=stat?await readFile(file,'utf8'):'';
  const line='TRACKER_SCRYPT='+hash;
  const pattern=/^[ \t]*(?:export[ \t]+)?TRACKER_SCRYPT[ \t]*=.*$/gm;
  const updated=pattern.test(env)?env.replace(pattern,line):env+(env.endsWith('\n')?'':'\n')+line+'\n';
  await writeFile(file,updated,{mode:0o600});
  console.log('Saved locally. Copy only the next line into Vercel as TRACKER_SCRYPT (Production, Sensitive). Keep it private.');
  console.log(hash);
}
try {await setup();} catch(e){console.error(e.message);process.exitCode=1;} finally {closePrompt();}
