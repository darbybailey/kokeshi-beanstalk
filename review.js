// SPDX-License-Identifier: MIT
(() => {
  'use strict';
  const api=window.KokeshiReview;
  const get=id=>document.getElementById(id);
  const make=(tag,text,css)=>{
    const node=document.createElement(tag);
    if(text!==undefined)node.textContent=text;
    if(css)node.className=css;
    return node;
  };
  const sides=['current','proposed'];
  const decisions={escalation:'More access requested',review:'Review existing access',reduced:'Less access requested',unchanged:'No changes selected'};
  const descriptions={
    escalation:'Check each increase against the task. Remove permissions the agent can work without.',
    review:'Check the permissions below even though no category increased.',
    reduced:'Confirm the narrower permissions in the agent’s settings.',
    unchanged:'Set the current permissions or load two saved profiles. Check the actual limits even if both columns match.'
  };
  const headers=make('div',undefined,'choice head');
  for(const h of ['Permission','Current','Proposed'])headers.append(make('span',h));
  get('matrix').append(headers);
  const rows=new Map();
  let revision=0, report, sample=false;
  for(const {label,key,levels} of api.fields){
    const row=make('div',undefined,'choice'),cap=make('strong',label),note=make('small');
    cap.append(note);row.append(cap);
    for(const s of sides){
      const select=make('select');
      select.id=s+'-'+key;
      select.autocomplete='off';
      select.setAttribute('aria-label',label+', '+s);
      for(const level of levels)select.add(new Option(level.label,level.value));
      select.addEventListener('change',()=>{sample=false;update();});
      const wrapper=make('label');
      wrapper.append(make('span',s==='current'?'Current':'Proposed'),select);
      row.append(wrapper);
    }
    rows.set(key,{row,note});get('matrix').append(row);
  }
  function snapshot(side){
    const data={format:api.format};
    for(const {key} of api.fields)data[key]=get(side+'-'+key).value;
    return JSON.stringify(data,null,2);
  }
  function set(side,profile){
    for(const {key} of api.fields)get(side+'-'+key).value=profile[key];
  }
  function alertUser(text,bad=false){
    get('notice').textContent=text;
    get('notice').className=bad?'bad':'';
  }
  function update(){
    revision++;alertUser('');
    get('download').disabled=get('print').disabled=false;
    get('mode').textContent=sample?'Example only. A draft assistant now wants to send messages and use more services.':'Match the current column to your agent, then adjust its proposed access.';
    report=api.review(snapshot('current'),snapshot('proposed'));
    if(!report.ok){get('download').disabled=get('print').disabled=true;return alertUser('The profiles are incomplete.',true);}
    const {decision,changes,findings,increases,decreases}=report;
    const heading=get('decision');heading.textContent=decisions[decision];heading.dataset.state=decision;
    get('jump').textContent='View comparison · '+increases+' broader';
    get('counts').textContent=increases+' broader · '+decreases+' narrower · '+(changes.length-increases-decreases)+' unchanged';
    get('explain').textContent=descriptions[decision];
    get('bar').replaceChildren();
    const paper=get('paper');
    paper.replaceChildren(make('h2',heading.textContent),make('p',get('counts').textContent),make('p',sample?'Illustrative example':'Declared permissions only'));
    for(const c of changes){
      const {row,note}=rows.get(c.key);
      row.className='choice '+c.direction;
      note.textContent={increase:'Broader',decrease:'Narrower',same:'Unchanged'}[c.direction];
      get('bar').append(make('span',undefined,c.direction));
      paper.append(make('p',c.label+'  ·  '+c.before+' → '+c.after));
    }
    get('findings').replaceChildren();
    for(const f of [...findings].sort((a,b)=>a.severity.localeCompare(b.severity))){
      const block=make('article',undefined,'finding '+f.severity);
      block.append(make('span',(f.added?'New':'Still applies')+' · '+f.severity+' priority'),make('h3',f.title),make('p',f.action));
      get('findings').append(block);paper.append(make('p',f.title+'. '+f.action));
    }
    paper.append(make('p','This comparison does not grant permission. Check real settings and scope separately.'));
  }
  function save(name,json){
    const url=URL.createObjectURL(new Blob([json+'\n'],{type:'application/json'}));
    const a=make('a');a.download='kokeshi-'+name+'.json';a.href=url;a.click();
    setTimeout(()=>URL.revokeObjectURL(url),30000);
  }
  for(const side of sides){
    const label=make('label','Open '+side,'button'),input=make('input');
    input.type='file';input.accept='.json,application/json';input.id='open-'+side;
    label.append(input);
    const button=make('button','Save '+side);
    button.addEventListener('click',()=>save(side,snapshot(side)));
    get('filegrid').append(label,button);
    input.addEventListener('change',async()=>{
      const file=input.files[0];input.value='';
      if(!file)return;
      const ticket=++revision;
      const fail=msg=>{if(ticket===revision)alertUser('No changes made. '+msg,true);};
      if(file.size>api.maxLength)return fail('Use a profile of 8 KiB or less.');
      try {
        const data=api.parse(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(await file.arrayBuffer()));
        if(ticket!==revision)return;
        if(!data.ok)return fail(data.error);
        set(side,data.profile);sample=false;update();alertUser('Opened the '+side+' profile.');
      }catch{fail('Choose a valid UTF-8 permission profile.');}
    });
  }
  get('example').onclick=()=>{set('current',api.parse(api.sampleBefore).profile);set('proposed',api.parse(api.sampleAfter).profile);sample=true;update();};
  get('copy').onclick=()=>{set('proposed',api.parse(snapshot('current')).profile);sample=false;update();};
  get('reset').onclick=()=>{for(const select of document.querySelectorAll('select'))select.selectedIndex=0;sample=false;update();};
  get('download').onclick=()=>save('review',JSON.stringify({format:'kokeshi-review/1',example:sample,...report},null,2));
  get('print').onclick=()=>window.print();
  update();
})();
