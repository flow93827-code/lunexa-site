// LUNEXA - main.js
let reels = [];
let reelIndex = 0;

function showPage(page){
  document.querySelectorAll(".section").forEach(s => s.classList.remove("active"));
  const el = document.getElementById(page + "Page");
  if(el) el.classList.add("active");
  if(page === "reels") refreshReels();
}

async function refreshReels(){
  const res = await fetch("/api/videos");
  const data = await res.json();
  reels = data.videos || [];
  reelIndex = 0;
  showReel();
}

function showReel(){
  const box = document.getElementById("reelBox");
  if(!box || !reels.length) return;
  const v = reels[reelIndex];
  box.innerHTML = "";
  const vid = document.createElement("video");
  vid.src = v.url;
  vid.autoplay = true;
  vid.loop = true;
  vid.controls = true;
  vid.style.width = "100%";
  vid.style.height = "100%";
  vid.style.objectFit = "cover";
  box.append(vid);
  document.getElementById("reelCaption").textContent = v.caption || "";
  document.getElementById("reelUser").textContent = "@" + v.username;
}

function nextReel(){
  if(!reels.length) return;
  reelIndex = (reelIndex + 1) % reels.length;
  showReel();
}

function likeReel(){
  alert("Liked! ❤️");
}

function shareReel(){
  alert("Link copied!");
}