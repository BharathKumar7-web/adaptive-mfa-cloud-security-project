const pad=document.getElementById('signaturePad'),ctx=pad.getContext('2d');let drawing=false,hasInk=false;ctx.lineWidth=3;ctx.lineCap='round';ctx.strokeStyle='#14264b';
function point(e){const r=pad.getBoundingClientRect();return {x:(e.clientX-r.left)*pad.width/r.width,y:(e.clientY-r.top)*pad.height/r.height};}
pad.addEventListener('pointerdown',e=>{drawing=true;hasInk=true;const p=point(e);ctx.beginPath();ctx.moveTo(p.x,p.y);pad.setPointerCapture(e.pointerId);});
pad.addEventListener('pointermove',e=>{if(!drawing)return;const p=point(e);ctx.lineTo(p.x,p.y);ctx.stroke();});
['pointerup','pointercancel'].forEach(ev=>pad.addEventListener(ev,()=>drawing=false));
document.getElementById('clearSignature').addEventListener('click',()=>{ctx.clearRect(0,0,pad.width,pad.height);hasInk=false;});
document.getElementById('signatureForm').addEventListener('submit',e=>{if(!hasInk){e.preventDefault();alert('Please draw your signature first.');return;}document.getElementById('signature_image').value=pad.toDataURL('image/png');});