'use strict';
// 配对只经扫码页中转密文。实时画面是单向视频，不传声音。拍摄端永远负责本机录像。
window.duo = (() => {
  let session;
  const current = s => session === s && s.pc.signalingState !== 'closed';
  const random = () => crypto.getRandomValues(new Uint32Array(1))[0];
  function close(reason) {
    const s = session;
    session = null;
    if (s) {
      if (s.host && C.remoteCount && C.busy === 'count') {
        const cancel = $('.cancel-count');
        if (cancel) cancel.click();
        else { C.seq++; C.busy = ''; } // 仍在检查拍摄空间
      }
      clearInterval(s.pulse);
      clearTimeout(s.deadline);
      if (s.ch?.readyState === 'open') s.ch.send('{"bye":true}');
      s.pc.close();
    }
    $('#duo-live')?.remove();
    $('.pr')?.classList.remove('remote');
    const trigger = $('#duo-host') || $('#duo-join');
    if (trigger) trigger.hidden = false;
    if (reason) toast(reason, 'err');
  }
  function fail(s, err) {
    if (current(s)) close(err?.message || '连接中断，请回拍摄端检查录像');
  }
  function relay(s, action, data) {
    return new Promise((resolve, reject) => {
      const ref = random().toString(16) + random().toString(16);
      const tab = window.opener;
      const finish = reply => {
        clearTimeout(timer);
        window.removeEventListener('message', handle);
        if (current(s) && reply?.ok) resolve(reply.data);
        else reject(Error('配对未完成，请检查扫码页和两分钟配对码'));
      };
      const handle = e => {
        if (e.origin === s.origin && e.source === tab && e.data?.type === 'kb-duo-reply' && e.data.ref === ref)
          finish(e.data.reply);
      };
      const timer = setTimeout(finish, 7500);
      window.addEventListener('message', handle);
      tab.postMessage({type:'kb-duo',ref,packet:{room:s.room,action,data}},s.origin);
    });
  }
  async function local(s, desc) {
    await s.pc.setLocalDescription(desc);
    for (let i=0; i<45 && current(s) && s.pc.iceGatheringState!=='complete'; i++) await sleep(100);
    if (!current(s)) throw Error();
    return seal({ kind:'duo', room:s.room, nonce:s.nonce, id:s.t.id, script:s.script,
      type:desc.type, sdp:s.pc.localDescription.sdp }, A.K);
  }
  async function remote(s, data, type) {
    const msg = await openEnv(data, A.K);
    if (!current(s) || msg.kind !== 'duo' || msg.room !== s.room || msg.type !== type ||
        !msg.nonce || (s.host && msg.nonce !== s.nonce)) throw Error('配对信息不匹配');
    if (msg.id !== s.t.id || msg.script !== s.script) throw Error('请在两台手机打开同一篇、同一版本的文案');
    s.nonce = msg.nonce;
    await s.pc.setRemoteDescription({type, sdp:msg.sdp});
  }
  function state() {
    return { mode:C.busy || (C.out ? 'ready' : 'waiting'), key:C.take?.meta.mk || C.review?.mk || '',
      progress:PR.p?.v || 0, elapsed:camRecording() ? fmtSec((Date.now()-C.t0)/1000) : '0:00',
      saving:!!C.review?.saving, interrupted:!!C.review?.m.interrupted };
  }
  async function command(s, msg) {
    if (!current(s) || route.name !== 'cam' || document.hidden || s.locked || s.t.id !== route.arg) return;
    const now = state();
    if (msg.key !== now.key || msg.mode !== now.mode) return;
    if (msg.action === 'start' && now.mode === 'ready') $('#cshoot').click();
    if (msg.action === 'stop' && now.mode === 'recording') camStop();
    if (['keep','again'].includes(msg.action) && now.mode === 'review' && !now.saving && !now.interrupted) {
      const review = C.review;
      s.locked = true;
      try {
        await keepTake(review.m);
        if (!current(s) || C.review !== review) return;
        closeReview(); // 保留草稿，不触发网页“已保存，完成”的删除逻辑。
        if (msg.action === 'again') $('#cshoot').click();
      } finally { s.locked = false; }
    }
  }
  function paint(s, msg) {
    if (!current(s) || !Number.isFinite(msg.progress)) return;
    s.last = msg;
    PR.p.seek(Math.min(PR.p.total, Math.max(0,msg.progress)));
    const labels = {ready:'拍摄机已就绪',count:'倒数中',recording:'录制中 '+msg.elapsed,stopping:'保存中',review:'已停，原片在拍摄机回看'};
    $('#duo-status').textContent = msg.interrupted ? '录制中断，请在拍摄机检查' : labels[msg.mode] || '等待拍摄机';
    for (const b of $$('[data-duo-action]')) {
      const ok = b.dataset.mode === msg.mode && !msg.saving && !msg.interrupted;
      b.disabled = !ok; b.hidden = !ok;
    }
  }
  function bind(s, ch) {
    if (!current(s) || s.ch) return;
    s.ch = ch;
    ch.onclose = () => fail(s);
    ch.onerror = () => fail(s);
    ch.onmessage = e => {
      if (!current(s)) return;
      let msg;
      try { msg = JSON.parse(e.data); } catch { return; }
      if (!msg || msg.bye) return close('双机已断开，录像由拍摄端继续管理');
      s.seen = Date.now();
      if (s.host) command(s,msg).catch(err => fail(s,err));
      else paint(s,msg);
    };
    ch.onopen = () => {
      if (!current(s)) return;
      clearTimeout(s.deadline);
      if (s.host) $('#duo-status').textContent = '提词机已连接';
      else {
        $('#duo-join-box').remove();
        $('#duo-controls').hidden = false;
      }
      s.seen = Date.now();
      s.pulse = setInterval(() => {
        if (ch.readyState !== 'open' || Date.now()-s.seen > 10000) return fail(s);
        if (ch.bufferedAmount < 32768) ch.send(s.host ? JSON.stringify(state()) : '{}');
      }, s.host ? 250 : 1200);
    };
  }
  async function connect(s) {
    const hash = await crypto.subtle.digest('SHA-256',TE.encode(JSON.stringify(promptBlocks(s.t))));
    s.script = B64.enc(hash);
    const pc = s.pc;
    if (s.host) {
      s.room = String(100000 + random()%900000);
      s.nonce = random().toString(16) + random().toString(16);
      const track = C.out.getVideoTracks()[0];
      s.sender = pc.addTrack(track, new MediaStream([track]));
      bind(s,pc.createDataChannel('controls'));
      await relay(s,'offer',await local(s,await pc.createOffer()));
      if (!current(s)) return;
      $('#duo-status').innerHTML = '配对码 <b id="duo-code">'+s.room+'</b> · 两分钟有效';
      while (current(s) && !pc.remoteDescription) {
        await sleep(650);
        if (!current(s)) return;
        const answer = await relay(s,'readAnswer');
        if (answer) await remote(s,answer,'answer');
      }
      if (current(s)) {
        try {
          const params = s.sender.getParameters();
          if (params.encodings?.length) {
            params.encodings[0].maxBitrate = 480000;
            params.encodings[0].scaleResolutionDownBy = Math.max(1,Math.max(C.w,C.h)/640);
            await s.sender.setParameters(params);
          }
        } catch {} // 旧版浏览器自行调节预览码率。
      }
    } else {
      pc.ondatachannel = e => bind(s,e.channel);
      pc.ontrack = e => {
        if (!current(s) || e.track.kind !== 'video') return;
        const v = $('#duo-video');
        v.srcObject = new MediaStream([e.track]);
        v.play().catch(()=>{v.onclick=()=>v.play();});
      };
      await remote(s,await relay(s,'readOffer'),'offer');
      await relay(s,'answer',await local(s,await pc.createAnswer()));
    }
  }
  function begin(host, t, trigger) {
    if (session) return;
    if (!A.link || !window.opener || window.opener.closed)
      return toast('两台手机都要扫 Mac 的同一 Wi-Fi 码，从「同步进度」进入并保留扫码页。','err');
    if (!window.RTCPeerConnection) return toast('当前浏览器不支持双机，请改用单机拍摄','err');
    if (C.busy || A.pend || (host && !C.out)) return toast('请先结束计时，等取景画面就绪','err');
    if (host && !confirm('允许输入配对码的看稿设备预览无声画面，并遥控开始、停止和保留？退出双机会断开连接。')) return;
    const pc = new RTCPeerConnection({iceServers:[]});
    const s = session = {host,t,pc,origin:A.link};
    trigger.hidden = true;
    const bar = document.createElement('div');
    bar.id = 'duo-live';
    bar.innerHTML = '<div class="duo-head"><span id="duo-status">准备双机连接…</span><button class="btn sm" id="duo-exit">断开</button></div>';
    $('#prompter').after(bar);
    $('#duo-exit').onclick = () => close();
    pc.onconnectionstatechange = () => { if (pc.connectionState === 'failed') fail(s); };
    s.deadline = setTimeout(()=>fail(s,Error('配对码已失效，请重新连接')),120000);
    if (host) return connect(s).catch(e=>fail(s,e));
    PR.p.pause(); $('.pr').classList.add('remote');
    $('#duo-status').textContent = '输入拍摄机显示的六位码';
    bar.insertAdjacentHTML('beforeend',`<div id="duo-join-box"><input type="text" inputmode="numeric" id="duo-pin" maxlength="6" aria-label="配对码"><button class="btn pri" id="duo-connect">连接拍摄机</button></div>
      <div id="duo-controls" hidden><video id="duo-video" autoplay muted playsinline disablepictureinpicture></video>
      <button id="duo-start" data-duo-action="start" data-mode="ready" class="btn red" disabled>开始录像</button>
      <button id="duo-stop" data-duo-action="stop" data-mode="recording" class="btn red" disabled>停止录像</button>
      <button id="duo-keep" data-duo-action="keep" data-mode="review" class="btn" disabled>保留本遍</button>
      <button id="duo-again" data-duo-action="again" data-mode="review" class="btn" disabled>保留并重录</button></div>`);
    $('#duo-connect').onclick = () => {
      s.room = $('#duo-pin').value;
      if (!/^\d{6}$/.test(s.room)) return toast('请输入六位数字');
      $('#duo-connect').disabled = true;
      $('#duo-status').textContent = '正在核对稿件并连接…';
      connect(s).catch(e=>fail(s,e));
    };
    for (const b of $$('[data-duo-action]')) b.onclick = () => {
      if (s.ch?.readyState !== 'open' || !s.last || Date.now()-s.seen > 3000) return;
      s.ch.send(JSON.stringify({action:b.dataset.duoAction,mode:s.last.mode,key:s.last.key}));
      b.disabled = true;
    };
  }
  function mount(host,t) {
    const b = document.createElement('button');
    b.className = 'btn sm'; b.id = host ? 'duo-host' : 'duo-join';
    b.textContent = host ? '双机拍摄' : '双机遥控';
    b.onclick = () => begin(host,t,b);
    $(host ? '.cam' : '.pr-top').appendChild(b);
  }
  function updateVideo() {
    const s = session;
    if (s?.sender) s.sender.replaceTrack(C.out.getVideoTracks()[0]).catch(e=>fail(s,e));
  }
  window.addEventListener('pagehide',()=>close());
  return { mount, close, updateVideo };
})();
