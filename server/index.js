require('dotenv').config();const express=require('express');const cors=require('cors');const path=require('path');const fs=require('fs');
const store=require('./store');const api=require('./routes/api');
const app=express();app.use(cors());app.use(express.json({limit:'2mb'}));app.use('/api',api);
const dist=path.join(__dirname,'..','dist');if(fs.existsSync(dist)){app.use(express.static(dist));app.get('*',(req,res)=>res.sendFile(path.join(dist,'index.html')));}
app.use((err,req,res,next)=>{const s=err.status||err.statusCode||500;res.status(s).json({error:s<500?err.message:'internal error'});});
const PORT=process.env.PORT||5000;
if(require.main===module)store.init().then(mode=>app.listen(PORT,()=>console.log(`SIEM triage API on http://localhost:${PORT} storage=${mode}`))).catch(e=>{console.error(e);process.exit(1);});
module.exports=app;
