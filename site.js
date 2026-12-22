const fallback="https://github.com/erlix-co/erlix-scanner-releases/releases/latest";
const button=document.getElementById("download"), info=document.getElementById("release-info");
fetch("https://api.github.com/repos/erlix-co/erlix-scanner-releases/releases/latest",{headers:{Accept:"application/vnd.github+json"},cache:"no-cache"}).then(r=>{if(!r.ok)throw Error("release");return r.json()}).then(r=>{
 if(r.draft||r.prerelease||!Array.isArray(r.assets)||!/^v\d+\.\d+\.\d+$/.test(r.tag_name))return;
 const asset=r.assets.find(a=>a.name==="ErlixScanner-"+r.tag_name.slice(1)+".apk"&&a.browser_download_url==="https://github.com/erlix-co/erlix-scanner-releases/releases/download/"+r.tag_name+"/"+a.name);
 if(!asset||!Number.isSafeInteger(asset.size)||asset.size<=0||asset.size>150*1024*1024)return;button.href=asset.browser_download_url;info.textContent="גרסה "+r.tag_name.slice(1)+" · "+Math.round(asset.size/1048576)+" MB";
}).catch(()=>{button.href=fallback});
document.getElementById("share").addEventListener("click",async()=>{const status=document.getElementById("share-status");const url=location.protocol==="https:"?location.origin+location.pathname:fallback;try{if(navigator.share){await navigator.share({title:"Erlix Scanner",text:"אפליקציית סריקת מסמכים לאנדרואיד",url});return}await navigator.clipboard.writeText(url);status.textContent="הקישור הועתק"}catch(e){if(e.name!=="AbortError"){const shareUrl="https://wa.me/?text="+encodeURIComponent("Erlix Scanner "+url);window.open(shareUrl,"_blank","noopener")}}});
