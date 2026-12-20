"use strict";
const $=id=>document.getElementById(id);
let key="",page="dashboard",lang="zh",epoch=0;
const tr=(zh,en)=>lang==="zh"?zh:en;
const elt=(tag,text,cls)=>{const e=document.createElement(tag);if(text!==undefined)e.textContent=String(text);if(cls)e.className=cls;return e};
function btn(text,fn){const b=elt("button",text);b.type="button";b.addEventListener("click",fn);return b}
function panel(title){const p=elt("section",undefined,"panel");p.append(elt("h3",title));return p}
function notice(msg){$("notice").textContent=msg}
async function api(path,body){
  const generation=epoch;
  const options={headers:{"Authorization":"Bearer "+key,"X-Skyski-Request":"1"}};
  if(body!==undefined){options.method="POST";options.headers["Content-Type"]="application/json";options.body=JSON.stringify(body)}
  const res=await fetch(path,options);
  if(generation!==epoch)throw Error("locked");
  const data=await res.json();
  if(!res.ok)throw Error(data.error||"request_failed");
  return data;
}
function lock(){++epoch;key="";$("content").replaceChildren();$("notice").textContent="";$("workspace").hidden=true;$("login").hidden=false;$("lock").hidden=true;$("key").value=""}
$("lock").addEventListener("click",lock);
$("unlock").addEventListener("submit",async e=>{e.preventDefault();key=$("key").value;$("key").value="";try{await api("/api/status");$("login").hidden=true;$("workspace").hidden=false;$("lock").hidden=false;render()}catch{lock();alert("Authentication failed / 认证失败")}});
const navNames={dashboard:["工作台","Dashboard"],messages:["消息","Messages"],bridge:["互联","Rooms & identities"],settings:["设置","Settings"]};
document.querySelectorAll("nav button").forEach(b=>b.addEventListener("click",()=>{page=b.dataset.page;render()}));
function field(parent,title,value="",type="text"){const lab=elt("label",title);const input=elt("input");input.type=type;input.value=value;lab.append(input);parent.append(lab);return input}
function choice(parent,title,options,value){const lab=elt("label",title);const select=elt("select");for(const [v,t] of options){const o=elt("option",t);o.value=v;select.append(o)}select.value=value;lab.append(select);parent.append(lab);return select}
function historyPanel(kind,keyValue,rows){
  const p=panel(keyValue);
  for(const r of rows){const message=elt("div",undefined,"message");message.append(elt("small",new Date(r.created*1000).toLocaleString()+" · "+r.source+" · "+r.name),elt("p",r.body));p.append(message)}
  if(!rows.length)p.append(elt("p",tr("暂无记录","No records"),"muted"));
  if(kind==="private"){
    const f=elt("form"),lab=elt("label",tr("管理员回复","Administrator reply")),input=elt("textarea");input.required=true;lab.append(input);
    const send=elt("button",tr("加入发送队列","Queue reply"));send.type="submit";f.append(lab,send);
    f.onsubmit=async e=>{e.preventDefault();send.disabled=true;try{await api("/api/private-reply",{peer:keyValue,text:input.value});input.value="";notice(tr("已入队，尚未送达","Queued, not delivered"));}catch(err){notice(err.message)}finally{send.disabled=false}};
    p.append(f)
  }
  return p;
}
async function render(){
  const generation=epoch, current=page;const root=$("content");root.replaceChildren();notice("");
  for(const b of document.querySelectorAll("nav button")){b.textContent=tr(...navNames[b.dataset.page]);b.setAttribute("aria-current",b.dataset.page===page?"page":"false")}
  try{
    if(page==="dashboard"){
      const s=await api("/api/status"),g=elt("div",undefined,"grid");
      for(const [title,value] of [[tr("房间","Rooms"),s.rooms],[tr("联系人","Contacts"),s.contacts],["CrossTalk",s.crosstalk],["Telegram",s.telegram],["Console",s.console]]){
        const p=panel(title);p.append(elt("p",value));g.append(p)
      }
      const q=panel(tr("投递队列","Deliveries"));for(const [k,v] of Object.entries(s.deliveries))q.append(elt("p",k+" · "+v));
      const faults=panel(tr("故障记录","Faults"));for(const f of s.faults)faults.append(elt("p",f.kind+" · "+new Date(f.created*1000).toLocaleString()));
      if(epoch===generation&&page===current)root.append(g,q,faults)
    }else if(page==="messages"){
      const rooms=await api("/api/rooms"),contacts=await api("/api/contacts");
      if(epoch!==generation||page!==current)return;
      const p=panel(tr("消息","Messages")),row=elt("div",undefined,"row"),detail=elt("div");p.append(row,detail);
      for(const [kind,title,items] of [["room",tr("群聊","Groups"),rooms.map(x=>[x.id,x.name])],["private",tr("私聊","Private"),contacts.map(x=>[x.address,x.name])]]){
        row.append(btn(title,()=>{detail.replaceChildren();for(const [id,name] of items)detail.append(btn(name,async()=>{
          try{const rows=await api("/api/history?kind="+kind+"&key="+encodeURIComponent(id));
           if(epoch===generation&&page===current){const old=detail.querySelector(".panel");if(old)old.remove();detail.append(historyPanel(kind,id,rows))}}catch(err){notice(err.message)}
        }));if(!items.length)detail.append(elt("p",tr("暂无会话","No conversations")))}))
      }
      root.append(p);
    }else if(page==="bridge"){
      const [rooms,contacts,ids]=await Promise.all([api("/api/rooms"),api("/api/contacts"),api("/api/identities")]);
      if(epoch!==generation||page!==current)return;
      const tabs=elt("div",undefined,"row"),detail=elt("div");root.append(tabs,detail);
      function showRooms(){
        detail.replaceChildren();const list=panel(tr("房间","Rooms")),editor=panel(tr("房间设置","Room settings"));detail.append(list,editor);
        function edit(room={}){
          editor.replaceChildren(elt("h3",tr("房间设置","Room settings")));const form=elt("form");
          const id=field(form,tr("房间标识","Room ID"),room.id||"");id.required=true;id.readOnly=!!room.id;
          const name=field(form,tr("房间名称","Name"),room.name||"");name.required=true;
          const chat=field(form,tr("Telegram 群聊数字 ID（负数）","Telegram group numeric ID (negative)"),room.chat===undefined?"":String(room.chat));chat.required=true;chat.readOnly=!!room.id;
          const mode=choice(form,tr("加入方式","Join mode"),[["public",tr("公开","Public")],["protected",tr("可见受保护","Protected")],["hidden",tr("隐藏受保护","Hidden protected")]],room.mode||"public");
          const code=field(form,tr("加入码（留空保留已有码）","Join code (blank retains existing)"),"","password");
          const enabled=choice(form,tr("状态","State"),[["1",tr("启用","Enabled")],["0",tr("停用","Disabled")]],String(room.enabled??1));
          const age=field(form,tr("离线补发期限（秒，0=关闭）","Replay seconds (0=off)"),room.replay_seconds??0,"number");age.min="0";age.max="604800";
          const limit=field(form,tr("离线补发消息数量上限","Replay message limit"),room.replay_limit??0,"number");limit.min="0";limit.max="1000";
          const save=elt("button",tr("保存","Save"));form.append(save);
          form.onsubmit=async e=>{e.preventDefault();save.disabled=true;
            const obj={key:id.value,name:name.value,chat:Number(chat.value),mode:mode.value,enabled:enabled.value==="1",replay_seconds:Number(age.value),replay_limit:Number(limit.value)};
            if(code.value)obj.code=code.value;code.value="";
            try{await api("/api/room",obj);await render();notice(tr("已保存","Saved"))}catch(err){notice(err.message)}finally{save.disabled=false}};
          editor.append(form);
          if(room.id){editor.append(elt("h3",tr("房间成员","Room members")));for(const c of contacts.filter(c=>c.room===room.id))editor.append(elt("p",c.name+" · "+c.address))}
        }
        list.append(btn(tr("新建房间","New room"),()=>edit()));
        for(const r of rooms){const line=elt("div",undefined,"row");line.append(elt("strong",r.name+" · "+r.mode+" · "+r.members),btn(tr("编辑","Edit"),()=>edit(r)));list.append(line)}
        edit();
      }
      function showContacts(){
        detail.replaceChildren();const p=panel(tr("联系人与身份","Contacts & identities"));
        p.append(elt("p",tr("当前为查阅界面，真实 CrossTalk 联系人修改及身份验证传输尚未接入。","Read-only at this stage; live contact changes and identity proof adapters are pending."),"muted"));
        for(const c of contacts)p.append(elt("p",c.name+" · "+c.address+" · "+(c.room||"—")+" · "+(c.online?tr("在线","Online"):tr("离线","Offline"))));
        for(const id of ids)p.append(elt("p",id.platform+" · "+id.name+" · "+id.identity));
        detail.append(p)
      }
      tabs.append(btn(tr("房间","Rooms"),showRooms),btn(tr("联系人与身份","Contacts & identities"),showContacts));showRooms();
    }else{
      const p=panel(tr("设置","Settings"));
      const language=choice(p,tr("语言","Language"),[["zh","简体中文"],["en","English"]],lang);
      language.onchange=()=>{lang=language.value;document.documentElement.lang=lang==="zh"?"zh-CN":"en";render()};
      const theme=choice(p,tr("主题","Theme"),[["system",tr("跟随系统","System")],["light",tr("浅色","Light")],["dark",tr("深色","Dark")]],document.documentElement.dataset.theme||"system");
      theme.onchange=()=>{document.documentElement.dataset.theme=theme.value};
      p.append(elt("p",tr("当前仅本机管理密钥认证；Console 统一认证、外部服务配置及部署尚未验收。","Local admin key only; Console SSO, external providers and deployment are not yet verified."),"muted"));
      root.append(p)
    }
  }catch(err){if(epoch===generation&&page===current)notice(err.message)}
}
