package com.yooshastan.wonheeproxy;
public final class NativeRecoveryPlanTest {
 public static void main(String[] args){
  long total=0;
  for(int i=0;i<5;i++){long actual=NativeRecoveryPlan.delay(i);if(actual!=(1000L<<i))throw new AssertionError();total+=actual;}
  if(total!=31000)throw new AssertionError();
  for(int n:new int[]{-1,5}){try{NativeRecoveryPlan.delay(n);throw new AssertionError();}catch(IllegalArgumentException expected){}}
  NativeRecoveryPlan.RoleRetry a=new NativeRecoveryPlan.RoleRetry(),b=new NativeRecoveryPlan.RoleRetry();
  a.begin(100);if(!a.due(100)||b.pending)throw new AssertionError();
  a.attempt(100);a.waitHandshake(100);
  if(a.due(60099)||!a.due(60100)||b.pending)throw new AssertionError();
  for(int i=1;i<5;i++)a.attempt(60100+i*100000);
  if(a.canAttempt())throw new AssertionError();
  a.reset();if(a.pending||!a.canAttempt())throw new AssertionError();
  NativeRecoveryPlan.CandidateWait wait=new NativeRecoveryPlan.CandidateWait(1000);
  if(wait.mayPoll(1499)||!wait.mayPoll(1500)||wait.mayPoll(1501))throw new AssertionError("poll cadence");
  // The old recovery would have consumed all five attempts after 31 seconds.
  if(!wait.mayPoll(32000)||!wait.mayPoll(91000))throw new AssertionError("late network");
  if(wait.mayWait(90999)||wait.mayWait(121000)||wait.mayPoll(121000))throw new AssertionError("bounded wait");
  System.out.println("Bounded full and independent recovery backoff and candidate wait PASS");
 }
}
