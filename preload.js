const {contextBridge,ipcRenderer}=require('electron');
contextBridge.exposeInMainWorld('api',{cfgGet:()=>ipcRenderer.invoke('cfg:get'),cfgSet:c=>ipcRenderer.invoke('cfg:set',c),data:()=>ipcRenderer.invoke('data:get'),qr:t=>ipcRenderer.invoke('qr',t),save:o=>ipcRenderer.invoke('save',o),pdf:()=>ipcRenderer.invoke('pdf'),inv:(c,a)=>ipcRenderer.invoke(c,a)});
