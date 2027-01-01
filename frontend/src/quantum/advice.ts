export function groupAdvice<T extends {advice:string}>(items:T[]){
 const groups=new Map<string,T[]>();
 for(const item of items){
   const group=groups.get(item.advice);
   if(group)group.push(item);
   else groups.set(item.advice,[item]);
 }
 return Array.from(groups);
}
