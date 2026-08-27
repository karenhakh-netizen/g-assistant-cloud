import express from "express";
import cors from "cors";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import http from "http";
import jwt from "jsonwebtoken";
import bcrypt from "bcryptjs";
import crypto from "crypto";
import {WebSocketServer} from "ws";
import {PrismaClient,DeviceStatus} from "@prisma/client";

const prisma=new PrismaClient(),app=express();
app.use(helmet());
app.use(cors({origin:process.env.CORS_ORIGIN?.split(",")||false}));
app.use(express.json({limit:"256kb"}));
app.use("/auth",rateLimit({windowMs:15*60*1000,max:100}));
const PORT=Number(process.env.PORT||8080),WS_PORT=Number(process.env.WS_PORT||8081);
const AS=process.env.JWT_ACCESS_SECRET!,RS=process.env.JWT_REFRESH_SECRET!;
if(!AS||!RS)throw new Error("JWT secrets are required");

const primaryPerm={open_apps:true,files_read:true,files_write:true,browser:true,microphone:false,camera:false,calls:false,system_shutdown:false};
const pendingPerm={open_apps:false,files_read:false,files_write:false,browser:false,microphone:false,camera:false,calls:false,system_shutdown:false};
const hash=(v:string)=>crypto.createHash("sha256").update(v).digest("hex");
const access=(a:string,d:string,n:string)=>jwt.sign({sub:a,accountId:a,deviceId:d,agentName:n,type:"access"},AS,{expiresIn:"15m"});
async function refresh(a:string,d:string){const t=jwt.sign({accountId:a,deviceId:d,type:"refresh"},RS,{expiresIn:"30d"});await prisma.refreshToken.create({data:{accountId:a,deviceId:d,tokenHash:hash(t),expiresAt:new Date(Date.now()+30*86400000)}});return t;}
function auth(req:any,res:any,next:any){try{const h=String(req.headers.authorization||"");if(!h.startsWith("Bearer "))return res.status(401).json({error:"missing_token"});req.user=jwt.verify(h.slice(7),AS);next();}catch{res.status(401).json({error:"invalid_token"});}}
async function audit(a:string,action:string,actor?:string,target?:string,metadata?:any){await prisma.auditLog.create({data:{accountId:a,action,actorDeviceId:actor,targetDeviceId:target,metadata}});}
async function primary(req:any,res:any){const d=await prisma.device.findFirst({where:{accountId:req.user.accountId,deviceId:req.user.deviceId,isPrimary:true,status:DeviceStatus.ACTIVE}});if(!d){res.status(403).json({error:"primary_device_required"});return null;}return d;}

app.get("/health",(_,res)=>res.json({ok:true,service:"g-assistant-cloud",version:"1.1.7"}));
app.post("/auth/register",async(req,res)=>{try{
 const {accountType="PERSONAL",displayName,email,login,password,agentName,deviceName,deviceType="WINDOWS",deviceId,fingerprint}=req.body;
 if(!displayName||!login||!password||!agentName||!deviceId||!fingerprint)return res.status(400).json({error:"missing_required_fields"});
 if(await prisma.account.findUnique({where:{login}}))return res.status(409).json({error:"login_already_exists"});
 const r=await prisma.$transaction(async tx=>{const a=await tx.account.create({data:{accountType,displayName,email,login,passwordHash:await bcrypt.hash(password,12),agentName}});const d=await tx.device.create({data:{accountId:a.id,deviceId,fingerprint,name:deviceName||deviceId,type:deviceType,status:DeviceStatus.ACTIVE,isPrimary:true,permissions:primaryPerm,lastSeenAt:new Date()}});return{a,d};});
 await audit(r.a.id,"REGISTER_PRIMARY",r.d.deviceId,r.d.deviceId);
 res.json({accessToken:access(r.a.id,r.d.deviceId,r.a.agentName),refreshToken:await refresh(r.a.id,r.d.deviceId),accountId:r.a.id,agentName:r.a.agentName,deviceId:r.d.deviceId,isPrimary:true});
}catch(e){console.error(e);res.status(500).json({error:"registration_failed"});}});
app.post("/auth/login",async(req,res)=>{try{
 const {login,password,deviceId,deviceName="Windows Device",deviceType="WINDOWS",fingerprint=""}=req.body;
 const a=await prisma.account.findUnique({where:{login},include:{devices:true}});
 if(!a||!(await bcrypt.compare(password,a.passwordHash)))return res.status(401).json({error:"invalid_credentials"});
 let d=a.devices.find(x=>x.deviceId===deviceId);
 if(!d)d=await prisma.device.create({data:{accountId:a.id,deviceId,fingerprint,name:deviceName,type:deviceType,status:DeviceStatus.PENDING,isPrimary:false,permissions:pendingPerm,lastSeenAt:new Date()}});
 else d=await prisma.device.update({where:{id:d.id},data:{lastSeenAt:new Date()}});
 if(d.status!==DeviceStatus.ACTIVE)return res.status(403).json({error:"device_not_active",status:d.status,deviceId:d.deviceId});
 res.json({accessToken:access(a.id,d.deviceId,a.agentName),refreshToken:await refresh(a.id,d.deviceId),accountId:a.id,agentName:a.agentName,deviceId:d.deviceId,isPrimary:d.isPrimary});
}catch{res.status(500).json({error:"login_failed"});}});
app.post("/auth/refresh",async(req,res)=>{try{
 const {refreshToken}=req.body,p:any=jwt.verify(refreshToken,RS);
 const row=await prisma.refreshToken.findFirst({where:{accountId:p.accountId,deviceId:p.deviceId,tokenHash:hash(refreshToken),revokedAt:null}});
 if(!row||row.expiresAt<new Date())return res.status(401).json({error:"refresh_invalid"});
 await prisma.refreshToken.update({where:{id:row.id},data:{revokedAt:new Date()}});
 const a=await prisma.account.findUnique({where:{id:p.accountId}}),d=await prisma.device.findFirst({where:{accountId:p.accountId,deviceId:p.deviceId,status:DeviceStatus.ACTIVE}});
 if(!a||!d)return res.status(403).json({error:"device_not_active"});
 res.json({accessToken:access(a.id,d.deviceId,a.agentName),refreshToken:await refresh(a.id,d.deviceId),accountId:a.id,agentName:a.agentName,deviceId:d.deviceId,isPrimary:d.isPrimary});
}catch{res.status(401).json({error:"refresh_invalid"});}});
app.get("/devices",auth,async(req:any,res)=>res.json(await prisma.device.findMany({where:{accountId:req.user.accountId},orderBy:{createdAt:"asc"}})));
for(const [route,status,action] of [["approve",DeviceStatus.ACTIVE,"DEVICE_APPROVED"],["deny",DeviceStatus.DENIED,"DEVICE_DENIED"],["revoke",DeviceStatus.REVOKED,"DEVICE_REVOKED"]] as const){
 app.post(`/devices/:id/${route}`,auth,async(req:any,res)=>{const actor=await primary(req,res);if(!actor)return;const d=await prisma.device.findFirst({where:{id:req.params.id,accountId:req.user.accountId}});if(!d)return res.status(404).json({error:"device_not_found"});if(route==="revoke"&&d.isPrimary)return res.status(400).json({error:"cannot_revoke_primary"});const x=await prisma.device.update({where:{id:d.id},data:{status}});await audit(req.user.accountId,action,actor.deviceId,x.deviceId);res.json(x);});
}
app.post("/devices/:id/primary",auth,async(req:any,res)=>{const actor=await primary(req,res);if(!actor)return;const d=await prisma.device.findFirst({where:{id:req.params.id,accountId:req.user.accountId,status:DeviceStatus.ACTIVE}});if(!d)return res.status(404).json({error:"active_device_not_found"});await prisma.$transaction([prisma.device.updateMany({where:{accountId:req.user.accountId},data:{isPrimary:false}}),prisma.device.update({where:{id:d.id},data:{isPrimary:true}})]);await audit(req.user.accountId,"PRIMARY_CHANGED",actor.deviceId,d.deviceId);res.json({ok:true,primaryDeviceId:d.deviceId});});
app.patch("/devices/:id/permissions",auth,async(req:any,res)=>{const actor=await primary(req,res);if(!actor)return;const d=await prisma.device.findFirst({where:{id:req.params.id,accountId:req.user.accountId}});if(!d)return res.status(404).json({error:"device_not_found"});const x=await prisma.device.update({where:{id:d.id},data:{permissions:req.body.permissions||{}}});await audit(req.user.accountId,"DEVICE_PERMISSIONS_CHANGED",actor.deviceId,x.deviceId,req.body.permissions);res.json(x);});
app.get("/audit",auth,async(req:any,res)=>res.json(await prisma.auditLog.findMany({where:{accountId:req.user.accountId},orderBy:{createdAt:"desc"},take:100})));
http.createServer(app).listen(PORT);
const wss=new WebSocketServer({port:WS_PORT});
wss.on("connection",(s,req)=>{try{const u=new URL(req.url||"/","http://localhost"),t=u.searchParams.get("access_token");if(!t)return s.close(1008);const p:any=jwt.verify(t,AS);s.send(JSON.stringify({type:"CONNECTED",version:"1.1.7",deviceId:p.deviceId}));s.on("message",async raw=>{try{const m=JSON.parse(String(raw));if(m.type==="PING")s.send(JSON.stringify({type:"PONG",ts:Date.now()}));}catch{}});}catch{s.close(1008);}});
