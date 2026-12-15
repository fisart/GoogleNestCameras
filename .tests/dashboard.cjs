const {chromium}=require('playwright'), fs=require('node:fs'),assert=require('node:assert/strict');
(async()=>{
 const browser=await chromium.launch({executablePath:process.env.SYSTEM_PORTAL_BROWSER||undefined,headless:true});
 try{
 for(const width of [390,800,1440]){
 const page=await browser.newPage({viewport:{width,height:850},locale:'en-US'});
 const errors=[];page.on('pageerror',e=>errors.push(e.message));
 let streams=0;
 await page.route('**/*',async route=>{
  const u=new URL(route.request().url());
  assert.equal(u.host,'fixture.invalid');
  if(u.searchParams.has('camera'))streams++;
  if(u.searchParams.has('action'))return route.fulfill({json:{status:102,version:'2.0.0',updated:1,rows:[
   {kind:'CAMERA',label:'Pool',key:'abc',live:true,status:'UNKNOWN',values:{}},
   {kind:'CAMERA',label:'Offline',key:'def',live:true,status:'OFFLINE',values:{}},
   {kind:'THERMOSTAT',label:'Dining room',status:'ONLINE',values:{Temperature:21}},
   {kind:'DISPLAY',label:'<b>Display</b>',status:'UNKNOWN',values:{}}],events:[{label:'Pool',type:'Motion',at:'Yesterday'}]}});
  return route.fulfill({contentType:'text/html',body:fs.readFileSync(__dirname+'/../NestCameraViewer/dashboard.html','utf8').replace('@@nonce@@','abcd'),
    headers:{'Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-abcd'; connect-src 'self'"}});
 });
 await page.goto('https://fixture.invalid/hook/google_nest_17');
 await page.locator('#cards article').first().waitFor();
 for(const tab of ['Overview','Cameras','Thermostats','Displays','Events','Diagnostics','Administration']){
  await page.locator('nav').getByText(tab,{exact:true}).click();
  await page.locator('nav a[aria-current]').filter({hasText:tab}).waitFor({timeout:2500}).catch(async()=>assert.equal(await page.locator('nav a[aria-current]').innerText(),tab));
  if(tab==='Overview'){
   const overview=await page.locator('#cards').innerText();
   assert(overview.includes('1 offline · 1 without status')&&overview.includes('1 online')&&!overview.includes('0 online'));
  }
  if(tab==='Cameras'){
   assert.equal(await page.locator('#cards a').count(),1);
   const state=page.locator('#cards em').first();
   assert.equal(await state.innerText(),'Google did not report connectivity');
   for(const age of [1000,310000]){
    await page.evaluate(age=>{for(const key of ['abc','def'])sessionStorage.setItem('nest.played.17.'+key,String(Date.now()-age))},age);
    await page.locator('#reload').click();
    await page.getByText(age<300000?'Video played in the last 5 min':'Google did not report connectivity',{exact:true}).waitFor({timeout:3000});
    assert.equal(await page.locator('#cards em').last().innerText(),'Offline');
   }
  }
  if(tab==='Displays')assert.equal(await page.locator('#cards b').count(),0);
  if(tab==='Administration')assert.equal(await page.getByText('Apply and disable').isDisabled(),true);
  assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),tab+' width '+width);
 }
 await page.locator('#language').click();assert.equal(await page.locator('html').getAttribute('lang'),'de');
 assert.equal(streams,0);assert.deepEqual(errors,[]);await page.close();console.log('Dashboard passed at '+width+'px');
 }
 }finally{await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1});
