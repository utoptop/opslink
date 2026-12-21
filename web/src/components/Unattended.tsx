import { useCallback, useEffect, useState } from 'react';
import { ShieldCheck } from 'lucide-react';
import { ApiError, request } from '../lib/api';
import type { Translate } from './clientTemplates';

export function Recheck({ t, mfa }: { t: Translate; mfa: boolean }) {
  return (
    <>
      <label>
        {t('确认管理员密码', 'Confirm admin password')}
        <input autoComplete="current-password" type="password" name="pw" required />
      </label>
      {mfa && (
        <label>
          {t('动态验证码', 'Authenticator code')}
          <input
            name="otp"
            inputMode="numeric"
            pattern="[0-9]{6}"
            maxLength={6}
            autoComplete="one-time-code"
            required
          />
        </label>
      )}
    </>
  );
}

type Mode = 'manual'|'enabled'|'locked'|'unavailable'|'agent'|'collector';
type HostGrant = {host_id:string; jump?:boolean; status:Mode; result_status?:Mode; fingerprint:string|null; updated:number|null};
type Service = {configured:boolean; ready:boolean; hosts:HostGrant[]};
type Action = 'grant'|'lock'|'unlock'|'rotate'|'revoke';
type Props = {clientId:string; name:string; host:(id:string)=>string; t:Translate};

export function Unattended(props:Props) {
  const {clientId,t}=props;
  const [outputs, setOutputs]=useState(false);
  return <section className="ca-service">
    <header>
      <h3><ShieldCheck size={16}/>{clientId?t('无人值守 SSH','Unattended SSH'):t('独立 SSH 采集','Independent SSH collection')}</h3>
      {clientId&&<div className="ca-purpose">
        <button type="button" aria-pressed={!outputs} onClick={()=>setOutputs(false)}>{t('SSH 执行','Execution')}</button>
        <button type="button" aria-pressed={outputs} onClick={()=>setOutputs(true)}>{t('独立读取结果','Result access')}</button>
      </div>}
    </header>
    <Grants key={String(outputs)} {...props} outputs={outputs}/>
  </section>;
}

function Grants({clientId,name,host,t,outputs}:Props & {outputs:boolean}){
  const collection=!clientId;
  const endpoint=collection?'/clients/collection':'/clients/'+encodeURIComponent(clientId)+'/unattended';
  const [data,setData]=useState<Service>();
  const [error,fail]=useState('');
  const [busy,setBusy]=useState(false);
  const [ids,select]=useState<string[]>([]);
  const [choice,choose]=useState<{entries:HostGrant[];action:Action;mfa:boolean}>();
  const load=useCallback(async(signal:AbortSignal)=>{
    const d=await request<Service>(endpoint,{cache:'no-store',signal});
    if(!signal.aborted)setData(d);
  },[endpoint]);
  useEffect(()=>{
    const c=new AbortController();
    load(c.signal).catch(()=>{if(!c.signal.aborted)fail(t('授权状态读取失败，请重新打开。','Unable to load grants.'))});
    return ()=>c.abort();
  },[load]);
  const label={grant:t('授权','Grant'),lock:t('锁定','Lock'),unlock:t('解锁','Unlock'),rotate:t('重新加密','Re-encrypt'),revoke:t('撤销授权','Revoke grant')};
  const state={manual:t('未单独授权','No separate grant'),enabled:t('已授权','Granted'),locked:t('已锁定','Locked'),unavailable:t('暂不可用','Unavailable'),agent:t('独立 Agent 采集','Agent'),collector:t('采集专用密钥','Collector key')};
  const mode=(e:HostGrant)=>outputs?(e.result_status||'manual'):e.status;
  const actions=(e:HostGrant):Action[]=>{
    const can=data?.ready&&e.fingerprint&&(outputs||!e.jump);
    switch(mode(e)){
      case 'manual':return can?['grant']:[];
      case 'locked':return can?['unlock','revoke']:['revoke'];
      case 'enabled':return !outputs&&can?['lock','rotate','revoke']:['lock','revoke'];
      default:return e.updated&&!outputs?can?['rotate','revoke']:['revoke']:[];
    }
  };
  const rows=data?.hosts||[];
  const selected=rows.filter(e=>ids.includes(e.host_id));
  const common=(Object.keys(label) as Action[]).filter(a=>selected.every(e=>actions(e).includes(a)));
  const scope=collection?t('只允许执行固定监控采样。不会赋予 API 客户端执行权限。','Only the fixed collector can use this grant.'):
    outputs?t('只对授权后新提交的任务独立加密结果。锁定后不能读取，撤销后原独立结果无法再解密。不会授予执行权限。','New tasks get a separate encrypted result. Revocation permanently removes access to those results. No SSH rights are added.'):
    t('仅授权当前密钥在退出或重启后通过已验证的直连主机执行允许的操作。仍需遵守审批和工具限制。','This key may use permitted SSH tools after logout or restart. Approval rules still apply.');
  async function commit(entries:HostGrant[],action:Action,form?:FormData){
    if(busy||!entries.length||entries.length>50)return;
    if(!confirm(label[action]+' · '+name+'\n'+entries.map(e=>host(e.host_id)).join('、')+'\n'+scope+'\n'+
      (action==='revoke'||action==='lock'?t('已经发出的命令不能撤回。','Sent commands cannot be recalled.'):'')
    ))return;
    setBusy(true);fail('');
    try{
      await request(endpoint,{method:'POST',body:JSON.stringify({action,...(outputs?{purpose:'result'}:{}),
        targets:entries.map(e=>({host_id:e.host_id,fingerprint:e.fingerprint||''})),
        ...(form?{password:form.get('pw'),otp:form.get('otp')||''}:{})})});
      choose(undefined);select([]);setData(undefined);
      await load(AbortSignal.timeout(10000));
    }catch(err){fail(err instanceof ApiError?err.message:t('请刷新后复核授权状态。','Refresh and check status.'))}
    finally{setBusy(false)}
  }
  async function prepare(entries:HostGrant[],action:Action){
    choose(undefined);
    if(action==='lock'||action==='revoke')return commit(entries,action);
    setBusy(true);fail('');
    try{
      const mfa=(await request<{totp:boolean}>('/auth/methods',{cache:'no-store'})).totp;
      choose({entries,action,mfa});
    }catch{fail(t('无法读取验证方式。','Unable to load verification methods.'))}
    finally{setBusy(false)}
  }
  return <>
    {error&&<p role="alert" className="ca-warning">{error}</p>}
    {!data&&!error&&<p role="status">{t('读取授权中…','Loading…')}</p>}
    {data&&<>
      <b>{data.ready?t('服务密钥可用','Service key ready'):data.configured?t('服务密钥不可用','Service key unavailable'):t('手动解锁模式','Manual mode')}</b>
      <p>{scope}</p>
      {!data.ready&&<details open><summary>{t('启用无人值守','Enable unattended access')}</summary>
        <p>{t('在数据目录之外挂载只读的 32 字节随机密钥，权限 0400 或 0600，重启后复核指纹授权。','Mount a separate 32-byte key outside data with 0400 or 0600 permissions. Restart and verify fingerprints.')}</p>
        <pre dir="ltr">{'[unattended]\nenabled = true\nkey_file = "/run/secrets/opslink-unattended"'}</pre>
      </details>}
      {rows.length>1&&<div className="ca-purpose">
        <button type="button" disabled={busy} onClick={()=>{choose(undefined);select(ids.length?[]:rows.filter(e=>actions(e).includes('grant')).slice(0,50).map(e=>e.host_id))}}>
          {ids.length?t('清空选择','Clear selection'):t('选择可授权主机','Select eligible hosts')}
        </button>
        {selected.length>0&&(common.length?common.map(a=><button type="button" disabled={busy} key={a} onClick={()=>void prepare(selected,a)}>{label[a]} · {selected.length}</button>):<small>{t('请勾选同一授权状态的主机','Select hosts in the same state')}</small>)}
      </div>}
      {rows.map(e=><div className="ca-grant" key={e.host_id}>
        <div>
          <label>{rows.length>1&&<input type="checkbox" checked={ids.includes(e.host_id)} disabled={busy||!actions(e).length||(!ids.includes(e.host_id)&&ids.length>=50)}
            onChange={()=>{choose(undefined);select(before=>before.includes(e.host_id)?before.filter(h=>h!==e.host_id):[...before,e.host_id])}}/>}
            <strong>{host(e.host_id)}</strong> · {state[mode(e)]}
          </label>
          {e.jump&&!outputs&&<small>{t('跳板连接请使用独立 Agent 或手动解锁','Use an Agent or unlock manually for jump hosts')}</small>}
          <code>{e.fingerprint||t('请先验证主机指纹','Verify the SSH host identity first')}</code>
        </div>
        <footer>{actions(e).map(a=><button type="button" disabled={busy} key={a} onClick={()=>void prepare([e],a)}>{label[a]}</button>)}</footer>
      </div>)}
      {choice&&<form className="ca-form" onSubmit={e=>{e.preventDefault();const form=new FormData(e.currentTarget);e.currentTarget.reset();void commit(choice.entries,choice.action,form)}}>
        <p>{t('确认以下主机与指纹','Confirm hosts and fingerprints')}</p>
        {choice.entries.map(e=><code key={e.host_id}>{host(e.host_id)} · {e.fingerprint}</code>)}
        <div className="ca-two"><Recheck t={t} mfa={choice.mfa}/></div>
        <footer><button type="button" disabled={busy} onClick={()=>choose(undefined)}>{t('取消','Cancel')}</button>
          <button type="submit" className="ca-primary" disabled={busy}>{label[choice.action]}</button>
        </footer>
      </form>}
    </>}
  </>
}
