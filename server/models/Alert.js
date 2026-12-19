const mongoose=require('mongoose');
const alertSchema=new mongoose.Schema({
 title:{type:String,required:true,trim:true},type:{type:String,default:'default'},severity:{type:String,enum:['low','medium','high','critical'],default:'medium'},
 source:{type:String,default:'manual'},description:{type:String,default:''},asset:{type:String,default:''},user:{type:String,default:''},
 decision:{type:String,enum:['escalate','auto_close','human_review']},confidence:Number,riskScore:Number,reasons:[String],playbook:[String],
 status:{type:String,enum:['open','approved','overridden','closed'],default:'open'},
 feedback:{analystDecision:String,note:String,by:String,at:Date}
},{timestamps:true});
module.exports=mongoose.models.Alert||mongoose.model('Alert',alertSchema);
