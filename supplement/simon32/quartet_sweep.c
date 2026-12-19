/* Independent 16-bit-word SPECK/SIMON quartet verifier.
 * Build: clang -O3 -pthread quartet_sweep.c -o quartet_sweep
 * Args: cipher rounds delta nabla key log2_trials threads exhaustive|random
 * Exhaustive mode uses one representative per delta-pair, and is complete
 * only at log2_trials=31. Random mode draws plaintexts with replacement.
 * For each successful quartet it independently replays the selected candidate.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <time.h>
#include <math.h>
typedef uint16_t V __attribute__((vector_size(16)));
typedef struct {V x,y;} State;
static const uint64_t Z0=UINT64_C(4506230155203752166);
static int simon, rounds, nthreads, random_mode;
static uint32_t delta,nabla;
static uint64_t master, trials;
static V keys[32];
static inline uint16_t rol16(uint16_t x,unsigned r){return (uint16_t)((x<<r)|(x>>(16-r)));}
static inline uint16_t ror16(uint16_t x,unsigned r){return (uint16_t)((x>>r)|(x<<(16-r)));}
static inline V splat(uint16_t x){return (V){x,x,x,x,x,x,x,x};}
static inline V vl(V x,unsigned r){return (x<<r)|(x>>(16-r));}
static inline V vr(V x,unsigned r){return (x>>r)|(x<<(16-r));}
static inline State enc(State s){
 if(simon){for(int r=0;r<rounds;r++){V x=s.y^(vl(s.x,1)&vl(s.x,8))^vl(s.x,2)^keys[r];s.y=s.x;s.x=x;}}
 else {for(int r=0;r<rounds;r++){s.x=(vr(s.x,7)+s.y)^keys[r];s.y=vl(s.y,2)^s.x;}}
 return s;
}
static inline State dec(State s){
 if(simon){for(int r=rounds-1;r>=0;r--){V y=s.x^(vl(s.y,1)&vl(s.y,8))^vl(s.y,2)^keys[r];s.x=s.y;s.y=y;}}
 else {for(int r=rounds-1;r>=0;r--){s.y=vr(s.y^s.x,2);s.x=vl((s.x^keys[r])-s.y,7);}}
 return s;
}
static uint16_t scalar_keys[32];
static uint32_t scalar_step(uint32_t s,uint16_t k,int inv){
 uint16_t x=s>>16,y=s,t;
 if(simon){if(inv){t=x^(rol16(y,1)&rol16(y,8))^rol16(y,2)^k;x=y;y=t;}
 else {t=y^(rol16(x,1)&rol16(x,8))^rol16(x,2)^k;y=x;x=t;}}
 else if(inv){y=ror16(y^x,2);x=rol16((uint16_t)((x^k)-y),7);}
 else {x=(uint16_t)(ror16(x,7)+y)^k;y=rol16(y,2)^x;}
 return ((uint32_t)x<<16)|y;
}
static void schedule(uint64_t key){
 uint16_t k[32],l[35];
 if(simon){for(int i=0;i<4;i++)k[i]=key>>(16*i);
 for(int i=0;i<rounds-4;i++){uint16_t t=ror16(k[i+3],3)^k[i+1];k[i+4]=k[i]^t^ror16(t,1)^0xfffc^((Z0>>(61-i%62))&1);}}
 else {k[0]=key;l[0]=key>>16;l[1]=key>>32;l[2]=key>>48;
 for(int i=0;i<rounds-1;i++){l[i+3]=(uint16_t)(ror16(l[i],7)+k[i])^i;k[i+1]=rol16(k[i],2)^l[i+3];}}
 for(int i=0;i<rounds;i++){scalar_keys[i]=k[i];keys[i]=splat(k[i]);}
}
static int candidate(uint32_t x,int selected){
 uint32_t s[4][33];s[0][0]=x;s[1][0]=x^delta;
 for(int j=0;j<2;j++){for(int r=0;r<rounds;r++)s[j][r+1]=scalar_step(s[j][r],scalar_keys[r],0);
 s[j+2][rounds]=s[j][rounds]^nabla;for(int r=rounds-1;r>=0;r--)s[j+2][r]=scalar_step(s[j+2][r+1],scalar_keys[r],1);}
 if(!simon && rounds==10 && delta==0x28000010 && nabla==0x850a9520){
 const uint32_t up[]={0x28000010,0x00400000,0x80008000,0x81008102,0x8000840a};
 const uint32_t lo[]={0x28000010,0x00400000,0x80008000,0x81008102,0x8000840a,0x850a9520};
 for(int r=0;r<=4;r++)if((s[0][r]^s[1][r])!=up[r]||(s[2][r]^s[3][r])!=up[r])return 0;
 for(int r=5;r<=10;r++)if((s[0][r]^s[2][r])!=lo[r-5]||(s[1][r]^s[3][r])!=lo[r-5])return 0;
 return 1;
 }
 if(simon && rounds==13 && delta==0x00014004 && nabla==0x40040001){
 const uint32_t up[]={0x00014004,0x40000001,0x00004000,0x40000000,0x00014000,0x40040001,0x00104004,0x40440010,0x01014044};
 const uint32_t lo[]={0x40440101,0x00104044,0x40040010,0x00014004,0x40000001,0x00004000,0x40000000,0x00014000,0x40040001};
 for(int r=0;r<=5;r++)if((s[0][r]^s[1][r])!=up[r]||(s[2][r]^s[3][r])!=up[r])return 0;
 for(int r=8;r<=13;r++)if((s[0][r]^s[2][r])!=lo[r-5]||(s[1][r]^s[3][r])!=lo[r-5])return 0;
 if(selected){for(int r=6;r<8;r++)if((s[0][r]^s[1][r])!=up[r]||(s[2][r]^s[3][r])!=up[r])return 0;
 for(int r=6;r<8;r++)if((s[0][r]^s[2][r])!=lo[r-5]||(s[1][r]^s[3][r])!=lo[r-5])return 0;}
 return 1;
 }
 return 0;
}
static uint64_t mix(uint64_t z){z=(z^(z>>30))*UINT64_C(0xbf58476d1ce4e5b9);z=(z^(z>>27))*UINT64_C(0x94d049bb133111eb);return z^(z>>31);}
typedef struct {int id;uint64_t successes,degenerate,arms,selected;uint32_t first_external,first_selected;} Worker;
static void *work(void *arg){
 Worker *w=arg;uint64_t start=(trials/nthreads)*w->id,end=(trials/nthreads)*(w->id+1);
 unsigned bit=__builtin_ctz(delta);uint32_t mask=(UINT32_C(1)<<bit)-1;
 V dx=splat(delta>>16),dy=splat(delta),nx=splat(nabla>>16),ny=splat(nabla);
 for(uint64_t i=start;i<end;i+=8){
  uint16_t hi[8],lo[8];uint32_t input[8];
  for(unsigned j=0;j<8;j++){uint32_t v=i+j;input[j]=random_mode?(uint32_t)mix((i+j+1)*UINT64_C(0x9e3779b97f4a7c15)+UINT64_C(20261120)):(v&mask)|((v&~mask)<<1);hi[j]=input[j]>>16;lo[j]=input[j];}
  State a,b;memcpy(&a.x,hi,16);memcpy(&a.y,lo,16);b=(State){a.x^dx,a.y^dy};
  State c=enc(a),d=enc(b);V trivial=((c.x^d.x)==nx)&((c.y^d.y)==ny);
  c.x^=nx;c.y^=ny;d.x^=nx;d.y^=ny;c=dec(c);d=dec(d);
  V success=((c.x^d.x)==dx)&((c.y^d.y)==dy);
  for(int j=0;j<8;j++)if(success[j]){if(!w->successes)w->first_external=input[j];w->successes++;w->degenerate+=!!trivial[j];w->arms+=candidate(input[j],0);int yes=candidate(input[j],1);if(yes&&!w->selected)w->first_selected=input[j];w->selected+=yes;}
 }
 return NULL;
}
static void selftest(void){
 int oldround=rounds;uint64_t oldkey=master;
 rounds=simon?32:22;uint64_t key=simon?UINT64_C(0x1918111009080100):UINT64_C(0x1918111009080100);schedule(key);
 uint32_t plain=simon?0x65656877:0x6574694c,expected=simon?0xc69be9bb:0xa86842f2;
 State s={splat(plain>>16),splat(plain)},encrypted=enc(s),back=dec(encrypted);
 if((((uint32_t)encrypted.x[0]<<16)|encrypted.y[0])!=expected ||back.x[0]!=(plain>>16)||back.y[0]!=(plain&0xffff)){fprintf(stderr,"known-answer check failed\n");exit(3);}
 for(int j=0;j<100;j++){uint32_t p=(uint32_t)mix(j+99),v=p;for(int r=0;r<rounds;r++)v=scalar_step(v,scalar_keys[r],0);
 State z=enc((State){splat(p>>16),splat(p)});if(v!=(((uint32_t)z.x[0]<<16)|z.y[0])){fprintf(stderr,"scalar/vector mismatch\n");exit(3);}}
 rounds=oldround;master=oldkey;schedule(master);
}
int main(int argc,char **argv){
 if(argc!=9){fprintf(stderr,"cipher rounds delta nabla key log2_trials threads exhaustive|random\n");return 2;}
 simon=!strcmp(argv[1],"simon");if(!simon&&strcmp(argv[1],"speck"))return 2;
 rounds=atoi(argv[2]);delta=strtoul(argv[3],0,0);nabla=strtoul(argv[4],0,0);master=strtoull(argv[5],0,0);
 int exponent=atoi(argv[6]);nthreads=atoi(argv[7]);random_mode=!strcmp(argv[8],"random");
 if(rounds<1||rounds>32||!delta||!nabla||exponent<4||exponent>44||(!random_mode&&exponent>31)||nthreads<1||nthreads>32)return 2;
 trials=UINT64_C(1)<<exponent;if(trials%nthreads || (trials/nthreads)%8)return 2;
 selftest();pthread_t th[32];Worker ws[32]={0};struct timespec start,end;clock_gettime(CLOCK_MONOTONIC,&start);
 for(int i=0;i<nthreads;i++){ws[i].id=i;pthread_create(&th[i],NULL,work,&ws[i]);}
 uint64_t hits=0,deg=0,arms=0,sel=0;uint32_t first_external=0,first_selected=0;
 for(int i=0;i<nthreads;i++){pthread_join(th[i],NULL);if(!hits&&ws[i].successes)first_external=ws[i].first_external;if(!sel&&ws[i].selected)first_selected=ws[i].first_selected;hits+=ws[i].successes;deg+=ws[i].degenerate;arms+=ws[i].arms;sel+=ws[i].selected;}
 clock_gettime(CLOCK_MONOTONIC,&end);double elapsed=end.tv_sec-start.tv_sec+(end.tv_nsec-start.tv_nsec)*1e-9;
 printf("{\"cipher\":\"%s\",\"rounds\":%d,\"delta\":\"0x%08x\",\"nabla\":\"0x%08x\",\"key\":\"0x%016llx\",\"mode\":\"%s\",\"trials\":%llu,\"successes\":%llu,\"degenerate\":%llu,\"arms\":%llu,\"selected\":%llu,\"probability\":%.17g,\"seconds\":%.6f,\"threads\":%d,\"known_answer_passed\":true,\"first_external_plaintext\":\"0x%08x\",\"first_selected_plaintext\":\"0x%08x\"}\n",argv[1],rounds,delta,nabla,(unsigned long long)master,argv[8],(unsigned long long)trials,(unsigned long long)hits,(unsigned long long)deg,(unsigned long long)arms,(unsigned long long)sel,(double)hits/trials,elapsed,nthreads,first_external,first_selected);
}
