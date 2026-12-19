"use strict";
const $=id=>document.getElementById(id);
let key="", epoch=0, snapshot=null, cursor=0, gap=null, busy=false, refreshing=false, timer=null;
function node(tag,text,cls){const e=document.createElement(tag);e.textContent=text;if(cls)e.className=cls;return e}
function feedback(message){$("feedback").textContent=message}
async function api(path,payload={},session=epoch){
  const res=await fetch(path,{method:"POST",headers:{"Authorization":"Bearer "+key,"Content-Type":"application/json","X-Skyski-Request":"1"},body:JSON.stringify(payload),cache:"no-store",redirect:"error"});
  const data=await res.json();
  if(session!==epoch)throw new Error("session_changed");
  if(!res.ok){const err=new Error(data.error||"request_failed");err.data=data;err.status=res.status;throw err}
  return data;
}
const stateLabels={offline:"离线",connecting:"正在登录",synchronizing:"同步联系人",online:"在线",stopping:"正在停止",stopped:"已停止",disabled:"未启用",configured:"已配置",starting:"正在启动",running:"运行中",failed:"已停止（错误）",authenticated:"已认证"};
const serviceLabels={crosstalk:"CrossTalk（首选）",selfhost:"自建服务（备用）"};
function ref(){return snapshot?.connection?.generation}
function renderStatus(data){
  const old=ref();snapshot=data;
  $("state").textContent=stateLabels[data.state]||data.state;
  const select=$("service"),selected=select.value;
  const providers=data.services.map(s=>s.provider);
  if(select.options.length!==providers.length||providers.some((p,i)=>select.options[i]?.value!==p)){
    select.replaceChildren(...data.services.map(s=>{const o=node("option",serviceLabels[s.provider]+" · "+s.account);o.value=s.provider;return o}));
    if(providers.includes(selected))select.value=selected;
  }
  if(data.connection)select.value=data.connection.provider;
  showEndpoint();
  $("adapters").replaceChildren(...Object.entries(data.adapters).flatMap(([k,v])=>[node("dt",k==="email"?"Email":"Telegram"),node("dd",stateLabels[v]||v)]));
  $("connect").disabled=busy||data.state!=="offline"||data.login==="in_progress";
  $("disconnect").disabled=busy||!ref();
  $("service").disabled=busy||data.state!=="offline";
  $("password").disabled=busy||data.state!=="offline";
  $("consent").disabled=busy||data.state!=="offline";
  $("open").disabled=$("send").disabled=busy||data.state!=="online";
  if(old!==ref()){
    $("contacts").replaceChildren();
    $("peer").value="";$("body").value="";
  }
}
function showEndpoint(){const s=snapshot?.services.find(x=>x.provider===$("service").value);$("endpoint").textContent=s?"认证端点："+s.auth_endpoint:""}
function renderContacts(contacts){
  const els=contacts.map(c=>{const row=node("div","","contact");row.append(node("span",c.nickname+" · "+c.account+" · "+c.presence));const b=node("button","选择","secondary");b.type="button";b.disabled=!c.allowed||!c.eligible;b.addEventListener("click",()=>{$("peer").value=c.account});row.append(b);return row});
  $("contacts").replaceChildren(...(els.length?els:[node("p","暂无联系人","hint")]));
}
function renderEvents(records){
  for(const e of records){
    const row=node("div","","event");
    row.append(node("time","#"+e.sequence),node("span",[e.connection?.provider,e.kind,...e.data,e.delivery?("投递 "+e.delivery):"",e.error].filter(x=>x!==undefined&&x!==null&&x!=="").join(" · ")));
    $("events").append(row);
  }
  while($("events").childElementCount>300)$("events").firstElementChild.remove();
  if(records.length)$("events").scrollTop=$("events").scrollHeight;
}
async function refresh(){
  if(!key||refreshing)return;refreshing=true;const session=epoch;
  try{
    const data=await api("/api/status",{},session);renderStatus(data);
    if(data.state==="online"&&ref()){
      const result=await api("/api/contacts",{generation:ref()},session);renderContacts(result.contacts)
    }else $("contacts").replaceChildren(node("p","连接并完成同步后显示联系人","hint"));
    if(!gap){
      try{const events=await api("/api/events",{after:cursor},session);cursor=events.cursor;renderEvents(events.records)}
      catch(e){if(e.data?.error==="event_gap"){gap=e.data;$("resync").hidden=false;feedback("部分历史事件已经过期，请明确选择重新同步。")}else throw e}
    }
  }catch(e){if(session===epoch){if(e.status===401)lock();else feedback("刷新失败："+e.message)}}
  finally{refreshing=false}
}
async function action(fn){if(busy||!key)return;busy=true;const session=epoch;if(snapshot)renderStatus(snapshot);try{await fn(session)}catch(e){if(session===epoch){feedback(e.message==="policy_blocked"?"消息被本地内容规则阻止，未发送。":e.message==="rate_limited"?"消息超过防刷屏限制，未发送。":"操作未确认："+e.message+"。请先查看状态，不要直接重发。")}}finally{busy=false;if(session===epoch){if(snapshot)renderStatus(snapshot);await refresh()}}}
function lock(){epoch++;key="";snapshot=null;cursor=0;gap=null;$("key").value=$("password").value=$("body").value=$("peer").value="";$("consent").checked=false;$("events").replaceChildren();$("contacts").replaceChildren();$("bindings").replaceChildren();$("adapters").replaceChildren();$("service").replaceChildren();$("endpoint").textContent="";$("resync").hidden=true;$("workspace").hidden=true;$("unlock").hidden=false;$("state").textContent="未解锁";feedback("");clearInterval(timer);timer=null}
$("unlock-form").addEventListener("submit",async event=>{
  event.preventDefault();if(key||busy)return;key=$("key").value;$("key").value="";epoch++;const session=epoch;
  try{const data=await api("/api/status",{},session);$("unlock").hidden=true;$("workspace").hidden=false;renderStatus(data);await refresh();if(session===epoch)timer=setInterval(refresh,2000)}
  catch(e){if(session===epoch){lock();$("state").textContent="解锁失败"}}
});
$("lock").addEventListener("click",lock);
$("refresh").addEventListener("click",refresh);
$("service").addEventListener("change",showEndpoint);
$("connection").addEventListener("submit",event=>{
  event.preventDefault();if(busy||!key||snapshot?.state!=="offline"||!$("consent").checked)return;
  const password=$("password").value,provider=$("service").value;$("password").value="";$("consent").checked=false;
  action(async session=>{await api("/api/connect",{provider,password,confirm_legacy_tcp:true},session);feedback("已发起一次登录，请查看连接状态。")});
});
$("disconnect").addEventListener("click",()=>action(async session=>{await api("/api/disconnect",{generation:ref()},session);feedback("已断开")}));
$("open").addEventListener("click",()=>action(async session=>{await api("/api/open",{generation:ref(),peer:$("peer").value},session);feedback("已请求会话，请等待 ready 事件")}));
$("message").addEventListener("submit",event=>{
  event.preventDefault();if(busy||!key||snapshot?.state!=="online")return;
  const payload={generation:ref(),peer:$("peer").value,body:$("body").value};
  action(async session=>{const res=await api("/api/send",payload,session);$("body").value="";feedback("已提交，尚未确认投递："+res.delivery)});
});
$("resync").addEventListener("click",()=>{if(gap){cursor=gap.oldest-1;gap=null;$("resync").hidden=true;$("events").replaceChildren();refresh()}});
async function renderBindings(session){
  const data=await api("/api/telegram",{},session);
  const rows=data.bindings.map(b=>{const row=node("div","","binding");row.append(node("span",b.user_id+" · "+b.provider+" · "+b.peer+" · "+(b.receive?"双向":"仅发送")));
    const control=node("button",b.granted?"撤权":"授权","secondary");control.type="button";control.addEventListener("click",()=>action(async s=>{await api("/api/telegram/grant",{user_id:b.user_id,allowed:!b.granted,version:b.version},s);await renderBindings(s);feedback("授权已更新")}));row.append(control);return row});
  $("bindings").replaceChildren(...(rows.length?rows:[node("p","没有配置 Telegram 绑定","hint")]));
}
$("bindings-refresh").addEventListener("click",()=>action(renderBindings));
