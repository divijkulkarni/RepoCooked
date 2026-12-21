import React from "react";
import {Link,NavLink,useLocation} from "react-router-dom";
import {LayoutDashboard, ScanLine,Network,Files,Settings2,ArrowUpRight,Plus} from "lucide-react";
import {Brand} from "./Identity";
const pages=[["/dashboard","Overview",LayoutDashboard],["/scanner","Scanner",ScanLine],["/intelligence","Intelligence",Network],["/reports","Reports",Files],["/settings","Settings",Settings2]] as const;
export function AppShell({children}:{children:React.ReactNode}){
 const {pathname}=useLocation();
 const [signedIn,setSignedIn]=React.useState(false);
 React.useEffect(()=>{fetch('/api/auth/me').then(r=>r.ok?r.json():null).then(v=>setSignedIn(v?.authenticated===true)).catch(()=>{});},[]);

 const active=pathname.endsWith("/intelligence")?"/intelligence":pathname.startsWith("/scans/")?"/scanner":pathname;
 return <div className="workspace">
  <a className="sr-only focus:not-sr-only" href="#work">Skip to content</a>
  <header className="rc-top"><div className="frame"><Brand/>
    <nav aria-label="Workspace">{pages.map(([url,name,Icon])=><NavLink key={url} to={url} className={active===url?"current":""}><Icon size={16}/>{name}</NavLink>)}</nav>
    {signedIn && <button className="btn-secondary" onClick={async()=>{const r=await fetch("/api/auth/logout",{method:"POST"});if(r.ok)window.location.assign("/home");}}>Sign out</button>}
    <a className="review-link" href="/review/index.html">Review workspace <ArrowUpRight size={15}/></a>
  </div></header>
  <main id="work" className="frame">
    <div className="trail"><Link to="/">RepoCooked</Link> / {pages.find(p=>p[0]===active)?.[1]}{pathname.includes("/findings/")?" / Finding":pathname.startsWith("/scans/")&&active==="/scanner"?" / Results":""}
    {active!=="/dashboard" && pathname!=="/scanner" && <Link className="btn-secondary ml-auto" to="/scanner"><Plus size={15}/>New scan</Link>}</div>
    {children}
  </main>
  <footer className="frame"><span>RepoCooked · Local workspace</span><Link to="/settings">Analyzer status ↗</Link></footer>
 </div>
}
