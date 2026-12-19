const app=require('../server/index');const store=require('../server/store');let ready;
module.exports=async(req,res)=>{ready=ready||store.init();await ready;return app(req,res);};
