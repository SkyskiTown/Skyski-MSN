"use strict";
const $=id=>document.getElementById(id);
let key="", epoch=0, snapshot=null, cursor=0, gap=null, busy=false, refreshing=false, timer=null, pendingContact=null,identityNext=null;
const contactOutcomes=new Map(),identitySources=new Map();
function node(tag,text,cls){const e=document.createElement(tag);e.textContent=text;if(cls)e.className=cls;return e}
function feedback(message){$("feedback").textContent=message}
async function api(path,payload={},session=epoch){
  const res=await fetch(path,{method:"POST",headers:{"Authorization":"Bearer "+key,"Content-Type":"application/json","X-Skyski-Request":"1"},body:JSON.stringify(payload),cache:"no-store",redirect:"error"});
  const data=await res.json();
  if(session!==epoch)throw new Error("session_changed");
  if(!res.ok){const err=new Error(data.error||"request_failed");err.data=data;err.status=res.status;throw err}
  return data;
}
const stateLabels={offline:"离线",connecting:"正在登录",synchronizing:"同步联系人",online:"在线",stopping:"正在停止",stopped:"已停止",disabled:"未启用",configured:"已配置",starting:"正在启动",running:"运行中",recovering:"Telegram 桥接正在自动恢复",cursor_review:"Telegram 游标待检查（已暂停，见部署文档）",failed:"已停止（错误）",authenticated:"已认证"};
const loginLabels={authentication_failed:"认证未通过，请核对账户及密码",auth_tls_error:"认证 HTTPS 证书或 TLS 验证失败",auth_network_error:"无法连接 HTTPS 认证服务",auth_response_invalid:"认证服务响应不兼容",auth_redirect_blocked:"已阻止认证重定向",auth_challenge_unsupported:"不支持服务器认证挑战",server_rate_limited:"服务器报告限流，请稍后手动重试",server_unavailable:"服务器暂不可用",account_suspended:"服务器报告账户已停用",account_domain_rejected:"服务器拒绝此账户域名",account_not_authorized:"服务器报告账户未获授权",account_verification_required:"服务器要求验证账户",client_update_required:"服务器要求更新客户端",challenge_rejected:"服务器拒绝挑战响应",session_conflict:"服务器报告会话冲突",login_rejected:"服务器拒绝登录",protocol_error:"登录协议不兼容或连接中断",network_error:"网络连接失败",invalid_input:"账户或登录参数无效"};
const telegramDiagnostics={authentication_failed:"Bot Token 无效或已撤销。请在本机检查配置；如需更换 Token，须正常停止宿主。",forbidden:"Telegram 拒绝请求，请检查 Bot 权限。",webhook_active:"此 Bot 已配置 Webhook，无法开启长轮询。请确认现有集成并由管理员处理；不会自动删除 Webhook。",polling_conflict:"Telegram 长轮询冲突：检查是否有其他轮询程序或已设置 Webhook。不会自动删除 Webhook。",tls_error:"Telegram HTTPS 证书或 TLS 校验失败；请检查网络与系统证书，不要关闭校验。",local_permission_error:"本机网络权限不足。",identity_mismatch:"Telegram 返回的 Bot 与配置的数字 ID 不一致。请检查 Bot 配置。",response_invalid:"Telegram 返回无法确认的响应；不会自动重发消息。",cursor_review:"系统时钟或旧游标待核对；请先按部署文档处理，不要删除数据库。",local_failure:"本机持久化或运行错误，请核对状态目录权限、可用空间和实例互斥。"};
const serviceLabels={crosstalk:"CrossTalk（首选）",selfhost:"自建服务（备用）"};
function ref(){return snapshot?.connection?.generation}
function renderStatus(data){
  const old=ref();snapshot=data;
  const state=stateLabels[data.state]||data.state;
  $("state").textContent=state+(data.state==="offline"&&Object.hasOwn(loginLabels,data.login)?" · "+loginLabels[data.login]:"");
  const select=$("service"),selected=select.value;
  const providers=data.services.map(s=>s.provider);
  if(select.options.length!==providers.length||providers.some((p,i)=>select.options[i]?.value!==p)){
    select.replaceChildren(...data.services.map(s=>{const o=node("option",serviceLabels[s.provider]+" · "+s.account);o.value=s.provider;return o}));
    if(providers.includes(selected))select.value=selected;
  }
  if(data.connection)select.value=data.connection.provider;
  showEndpoint();
  $("adapters").replaceChildren(...Object.entries(data.adapters).flatMap(([k,v])=>[node("dt",k==="email"?"Email":"Telegram"),node("dd",stateLabels[v]||v)]));
  const diagnostic=data.telegram_diagnostic||{};
  $("telegram-diagnostic").hidden=!diagnostic.reason;
  $("telegram-diagnostic").textContent=diagnostic.reason?(telegramDiagnostics[diagnostic.reason]||"Telegram 已停止；请先排查故障再重试。 "):"";
  $("telegram-retry").hidden=!diagnostic.retryable;
  $("telegram-retry").disabled=busy||!diagnostic.retryable;
  $("connect").disabled=busy||data.state!=="offline"||data.login==="in_progress";
  $("disconnect").disabled=busy||!ref();
  $("service").disabled=busy||data.state!=="offline";
  $("password").disabled=busy||data.state!=="offline";
  $("consent").disabled=busy||data.state!=="offline";
  $("open").disabled=$("send").disabled=busy||data.state!=="online";
  $("contact-add").disabled=busy||!!pendingContact||data.state!=="online";
  if(old!==ref()){
    pendingContact=null;
    $("contacts").replaceChildren();
    $("peer").value="";$("body").value="";$("new-contact").value="";
  }
}
function showEndpoint(){const s=snapshot?.services.find(x=>x.provider===$("service").value);$("endpoint").textContent=s?"认证端点："+s.auth_endpoint:""}
async function changeContact(peer,operation,generation,session){
  const res=await api("/api/contact/change",{generation,peer,action:operation},session);
  pendingContact=res.operation;
  if(contactOutcomes.has(res.operation))showContactOutcome(contactOutcomes.get(res.operation));
  else feedback("联系人变更已提交，请等待服务器确认："+res.operation)
}
function showContactOutcome(e){
  if(pendingContact!==e.data[2])return;
  pendingContact=null;
  if(e.kind==="contact_changed")feedback("服务器已确认联系人变更："+e.data[0]);
  else feedback("联系人变更未完整确认，请重新连接并核对联系人列表。")
}
function renderContacts(contacts,generation){
  const pending=!!pendingContact||contacts.some(c=>c.changing);
  $("contact-add").disabled=busy||pending||snapshot?.state!=="online";
  const els=contacts.map(c=>{
    const row=node("div","","contact");
    const state=c.changing?"变更中":c.blocked?"已屏蔽":c.in_contacts?"联系人":"非好友 / 请求";
    row.append(node("span",c.display_name+" · "+c.account+" · "+(c.presence==="UNK"?"状态待确认":c.presence)+" · "+state));
    const controls=node("div","","contact-actions");
    const select=node("button","选择","secondary");select.type="button";select.disabled=!c.eligible||pending;
    select.addEventListener("click",()=>{if(ref()===generation)$("peer").value=c.account});controls.append(select);
    function addControl(label,operation,confirmText){
      const button=node("button",label,"secondary");button.type="button";button.disabled=busy||pending;
      button.addEventListener("click",()=>{
        if(ref()!==generation||busy||pendingContact||!key)return;
        if(confirmText&&!window.confirm(confirmText+" "+c.account+"？"))return;
        action(session=>changeContact(c.account,operation,generation,session))
      });
      controls.append(button)
    }
    if(!c.in_contacts&&!c.blocked)addControl("添加","add");
    if(c.in_contacts)addControl("删除","remove","删除联系人并撤销桥接授权");
    if(c.blocked)addControl("解除屏蔽","unblock","解除屏蔽");
    else addControl("屏蔽","block","屏蔽联系人并撤销桥接授权");
    row.append(controls);return row
  });
  $("contacts").replaceChildren(...(els.length?els:[node("p","暂无联系人","hint")]));
}
function renderEvents(records){
  for(const e of records){
    const row=node("div","","event");
    const data=e.kind==="message"&&e.display_name?[e.data[0],e.display_name,e.data[2]]:e.data;
    row.append(node("time","#"+e.sequence),node("span",[e.connection?.provider,e.kind,...data,e.delivery?("投递 "+e.delivery):"",e.error].filter(x=>x!==undefined&&x!==null&&x!=="").join(" · ")));
    $("events").append(row);
    if(["contact_changed","contact_rejected","contact_unknown"].includes(e.kind)){
      contactOutcomes.set(e.data[2],e);
      if(contactOutcomes.size>128)contactOutcomes.delete(contactOutcomes.keys().next().value);
      showContactOutcome(e)
    }
  }
  while($("events").childElementCount>300)$("events").firstElementChild.remove();
  if(records.length)$("events").scrollTop=$("events").scrollHeight;
}
async function refresh(){
  if(!key||refreshing)return;refreshing=true;const session=epoch;
  try{
    const data=await api("/api/status",{},session);renderStatus(data);
    if(data.state==="online"&&ref()){
      const generation=ref();const result=await api("/api/contacts",{generation},session);if(ref()===generation)renderContacts(result.contacts,generation)
    }else $("contacts").replaceChildren(node("p","连接并完成同步后显示联系人","hint"));
    if(!gap){
      try{const events=await api("/api/events",{after:cursor},session);cursor=events.cursor;renderEvents(events.records)}
      catch(e){if(e.data?.error==="event_gap"){gap=e.data;$("resync").hidden=false;feedback("部分历史事件已经过期，请明确选择重新同步。")}else throw e}
    }
  }catch(e){if(session===epoch){if(e.status===401)lock();else feedback("刷新失败："+e.message)}}
  finally{refreshing=false}
}
async function action(fn){if(busy||!key)return;busy=true;const session=epoch;if(snapshot)renderStatus(snapshot);try{await fn(session)}catch(e){if(session===epoch){feedback(e.message==="policy_blocked"?"消息被本地内容规则阻止，未发送。":e.message==="rate_limited"?"消息超过防刷屏限制，未发送。":"操作未确认："+e.message+"。请先查看状态，不要直接重发。")}}finally{busy=false;if(session===epoch){if(snapshot)renderStatus(snapshot);await refresh()}}}
function lock(){epoch++;key="";snapshot=null;pendingContact=null;contactOutcomes.clear();identityNext=null;identitySources.clear();resetIdentitySource();$("identity-code").value=$("identity-subject").value="";$("identity-result").hidden=true;$("identities").replaceChildren();$("identities-next").hidden=true;cursor=0;gap=null;$("key").value=$("password").value=$("body").value=$("peer").value=$("new-contact").value="";$("consent").checked=false;$("events").replaceChildren();$("contacts").replaceChildren();$("bindings").replaceChildren();$("adapters").replaceChildren();$("service").replaceChildren();$("endpoint").textContent="";$("resync").hidden=true;$("workspace").hidden=true;$("unlock").hidden=false;$("state").textContent="未解锁";feedback("");clearInterval(timer);timer=null}
$("unlock-form").addEventListener("submit",async event=>{
  event.preventDefault();if(key||busy)return;key=$("key").value;$("key").value="";epoch++;const session=epoch;
  try{const data=await api("/api/status",{},session);$("unlock").hidden=true;$("workspace").hidden=false;renderStatus(data);await refresh();if(session===epoch)timer=setInterval(refresh,2000)}
  catch(e){if(session===epoch){lock();$("state").textContent="解锁失败"}}
});
$("lock").addEventListener("click",lock);
$("refresh").addEventListener("click",refresh);
$("telegram-retry").addEventListener("click",()=>{if(snapshot?.telegram_diagnostic?.retryable)action(async session=>{await api("/api/telegram/retry",{},session);feedback("已请求仅重试 Telegram，CrossTalk 连接不受影响。请查看桥接状态。")})});
$("service").addEventListener("change",showEndpoint);
$("connection").addEventListener("submit",event=>{
  event.preventDefault();if(busy||!key||snapshot?.state!=="offline"||!$("consent").checked)return;
  const password=$("password").value,provider=$("service").value;$("password").value="";$("consent").checked=false;
  action(async session=>{await api("/api/connect",{provider,password,confirm_legacy_tcp:true},session);feedback("已发起一次登录，请查看连接状态。")});
});
$("contact-form").addEventListener("submit",event=>{
  event.preventDefault();if(busy||!key||snapshot?.state!=="online"||$("contact-add").disabled)return;
  const peer=$("new-contact").value.trim(),generation=ref();
  action(async session=>{await changeContact(peer,"add",generation,session);$("new-contact").value=""})
});
$("disconnect").addEventListener("click",()=>action(async session=>{await api("/api/disconnect",{generation:ref()},session);feedback("已断开")}));
$("open").addEventListener("click",()=>action(async session=>{await api("/api/open",{generation:ref(),peer:$("peer").value},session);feedback("已请求会话，请等待 ready 事件")}));
$("message").addEventListener("submit",event=>{
  event.preventDefault();if(busy||!key||snapshot?.state!=="online")return;
  const payload={generation:ref(),peer:$("peer").value,body:$("body").value};
  action(async session=>{const res=await api("/api/send",payload,session);$("body").value="";feedback("已提交，尚未确认投递："+res.delivery)});
});
$("resync").addEventListener("click",()=>{if(gap){cursor=gap.oldest-1;gap=null;pendingContact=null;$("resync").hidden=true;$("events").replaceChildren();refresh()}});
async function renderBindings(session){
  const data=await api("/api/telegram",{},session);
  const rows=data.bindings.map(b=>{const row=node("div","","binding");row.append(node("span",b.user_id+" · "+b.provider+" · "+b.peer+" · "+(b.receive?"双向":"仅发送")+(b.dynamic?" · 自动绑定 · "+(b.online?"已同步":"待服务端同步"):"")));
    const control=node("button",b.granted?"撤权":"授权","secondary");control.type="button";control.disabled=!!b.dynamic&&!b.granted;control.addEventListener("click",()=>action(async s=>{await api("/api/telegram/grant",{user_id:b.user_id,allowed:!b.granted,version:b.version},s);await renderBindings(s);feedback("授权已更新")}));row.append(control);return row});
  $("bindings").replaceChildren(...(rows.length?rows:[node("p","没有配置 Telegram 绑定","hint")]));
}
$("bindings-refresh").addEventListener("click",()=>action(renderBindings));

const platformLabels={mc:"Minecraft",telegram:"Telegram",msn:"MSN",email:"Email"};
function resetIdentitySource(){
  const o=node("option","新联系人");o.value="";$("identity-source").replaceChildren(o);
}
async function renderIdentities(session,after=""){
  const data=await api("/api/identities",{after},session);
  identitySources.clear();resetIdentitySource();
  const rows=data.contacts.map(c=>{
    for(const x of c.identities){
      if(!["telegram","msn"].includes(x.identity.platform))continue;
      const k=c.id+":"+x.identity.platform;
      identitySources.set(k,{contact_id:c.id,revision:c.revision,platform:x.identity.platform});
      const o=node("option",c.display_name+" · "+platformLabels[x.identity.platform]+" · "+x.identity.subject);
      o.value=k;$("identity-source").append(o);
    }
    const row=node("div","","binding");
    row.append(node("span",c.display_name+" · "+(c.display_source?platformLabels[c.display_source]:"未设置名称")));
    row.append(node("span",c.identities.map(x=>platformLabels[x.identity.platform]).join(" / "),"hint"));
    return row
  });
  $("identities").replaceChildren(...(rows.length?rows:[node("p","暂无已验证的跨平台身份","hint")]));
  identityNext=data.next;$("identities-next").hidden=!identityNext;
}
$("identities-refresh").addEventListener("click",()=>action(s=>renderIdentities(s)));
$("identities-next").addEventListener("click",()=>{if(identityNext)action(s=>renderIdentities(s,identityNext))});

$("identity-platform").addEventListener("change",()=>$("identity-auto-row").hidden=$("identity-platform").value!=="msn");
$("identity-form").addEventListener("submit",event=>{
  event.preventDefault();if(busy||!key)return;
  const platform=$("identity-platform").value,source=identitySources.get($("identity-source").value);
  const body={platform,subject:$("identity-subject").value.trim()};
  if(platform==="msn"){body.provider=$("service").value;body.auto_add=$("identity-auto").checked}
  if(source)body.source=source;
  $("identity-result").hidden=true;$("identity-code").value="";
  action(async session=>{
    const data=await api("/api/identity/challenge",body,session);
    $("identity-subject").value="";
    $("identity-code").value=data.command;
    $("identity-instructions").textContent=(data.source_first?"先使用所选已验证身份发送该语句，再使用目标身份发送。":"使用目标身份向桥接账户私聊发送该语句。")+" 10 分钟内有效；切勿公开或转发给其他联系人。"+(data.auto_add?"需等待服务端确认好友添加后才开启聊天。":"关联不代表聊天已获授权。");
    $("identity-result").hidden=false;feedback("已签发一次性绑定码");
  });
});
