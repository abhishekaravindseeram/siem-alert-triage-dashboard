// Storage abstraction: MongoDB via Mongoose when MONGODB_URI is set,
// otherwise in-memory demo store seeded with sample alerts (clearly labelled in /api/health).
const mongoose=require('mongoose');const Alert=require('./models/Alert');const seed=require('./data/seedAlerts');const {decide}=require('./services/decisionEngine');
let mem=[];let nextId=1;let mode='memory';
async function init(){
 if(process.env.MONGODB_URI){await mongoose.connect(process.env.MONGODB_URI);mode='mongodb';
   if(await Alert.countDocuments()===0)await Alert.insertMany(seed.map(a=>({...a,...decide(a)})));}
 else{mem=seed.map(a=>({_id:String(nextId++),...a,...decide(a),status:'open',createdAt:new Date()}));}
 return mode;}
const list=async()=>mode==='mongodb'?Alert.find().sort({createdAt:-1}).lean():[...mem].reverse();
const get=async(id)=>{try{return mode==='mongodb'?await Alert.findById(id).lean():mem.find(a=>a._id===String(id));}catch{return null;}};
// Whitelist client fields: a caller must not force _id/decision/confidence/status/feedback.
const FIELDS=['title','type','severity','source','description','asset','user'];
async function create(data={}){const clean={};for(const f of FIELDS)if(typeof data[f]==='string')clean[f]=data[f].trim();
 clean.severity=(clean.severity||'medium').toLowerCase();clean.type=clean.type||'default';clean.source=clean.source||'manual';clean.description=clean.description||'';
 const doc={...clean,...decide(clean),status:'open'};
 if(mode==='mongodb')return (await Alert.create(doc)).toObject();
 const a={_id:String(nextId++),...doc,createdAt:new Date()};mem.push(a);return a;}
async function update(id,patch){try{if(mode==='mongodb')return await Alert.findByIdAndUpdate(id,patch,{new:true}).lean();}catch{return null;}
 const a=mem.find(x=>x._id===String(id));if(a)Object.assign(a,patch);return a;}
module.exports={init,list,get,create,update,getMode:()=>mode};
