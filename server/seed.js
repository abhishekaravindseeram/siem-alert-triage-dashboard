require('dotenv').config();const store=require('./store');
store.init().then(async m=>{console.log('storage',m,'alerts',(await store.list()).length);process.exit(0);});
