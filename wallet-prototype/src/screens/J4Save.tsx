import React, { useEffect, useState } from 'react';
import { View, Pressable } from 'react-native';
import { Screen, T, PhysicalCard, Button, FaceIdSheet, Steps, Box, NamePicker } from '../kit';
import { community as c, myNames } from '../data';

const stepsNew = ['Creating your wallet', 'Creating your card', `Checking with ${c.name}`, 'Done'];
const stepsExisting = ['Creating your card', `Checking with ${c.name}`, 'Done'];

function Progress({ steps, go, slow }: { steps: string[]; go: (id: string) => void; slow?: boolean }) {
  const [i, setI] = useState(0);
  useEffect(() => {
    if (slow && i === steps.length - 2) return; // stalls on the network step
    if (i >= steps.length - 1) { const t = setTimeout(() => go('J5'), 700); return () => clearTimeout(t); }
    const t = setTimeout(() => setI(i + 1), 900);
    return () => clearTimeout(t);
  }, [i]);
  return (
    <View style={{ gap: 14 }}>
      <Steps items={steps} current={i} />
      {slow && i === steps.length - 2 ? (
        <Box dashed style={{ padding: 12 }}><T s="small">This is taking longer than usual. Your connection seems slow. We’ll keep trying; you can leave this screen and we’ll finish in the background.</T></Box>
      ) : null}
    </View>
  );
}

// J4: new wallet. One screen: what's about to happen, the phone's prompt, then named progress.
export function J4NewWallet({ go, slow }: { go: (id: string) => void; slow?: boolean }) {
  const [phase, setPhase] = useState<'intro' | 'prompt' | 'working'>('intro');
  const [name, setName] = useState('');
  return (
    <Screen overlay={phase === 'prompt' ? <FaceIdSheet title="Save a passkey for your card wallet?" account={name || 'you'} onDone={() => setPhase('working')} onCancel={() => setPhase('intro')} /> : null}>
      <View style={{ height: 20 }} />
      <T s="big">Save this card to your phone</T>
      <PhysicalCard community={c.name} type={c.cardType} holder={name || undefined} granter={`Offered by ${c.granter}`} />
      {phase !== 'working' && (
        <>
          <NamePicker names={[]} value={name} onChange={setName} prompt="What should people call you?" />
          <T>Your phone keeps your wallet yours, using the same lock you already use (Face ID, fingerprint or PIN). No password, no email.</T>
          <T s="small" muted>It’s saved with your phone’s backup, so a new phone can get it back.</T>
          <Button label="Save to my phone" onPress={() => setPhase('prompt')} />
          <Pressable onPress={() => go('S2X')}><T s="small" center style={{ textDecorationLine: 'underline' }}>I already have a wallet</T></Pressable>
        </>
      )}
      {phase === 'working' && <Progress steps={stepsNew} go={go} slow={slow} />}
    </Screen>
  );
}

export function J4Slow({ go }: { go: (id: string) => void }) { return <J4NewWallet go={go} slow />; }

// J4E: someone who already has a wallet. No setup, just confirm with the phone lock.
export function J4Existing({ go }: { go: (id: string) => void }) {
  const [phase, setPhase] = useState<'name' | 'prompt' | 'working'>('name');
  const [name, setName] = useState(myNames[0].name);
  return (
    <Screen overlay={phase === 'prompt' ? <FaceIdSheet title="Use your passkey for your card wallet?" account={name} signIn onDone={() => setPhase('working')} onCancel={() => setPhase('name')} /> : null}>
      <View style={{ height: 20 }} />
      <T s="big">Adding to your wallet</T>
      <PhysicalCard community={c.name} type={c.cardType} holder={name || undefined} granter={`Offered by ${c.granter}`} />
      {phase !== 'working' && (
        <>
          <NamePicker names={myNames.map((n) => n.name)} value={name} onChange={setName} prompt={`How do you want to be known at ${c.name}?`} />
          <Button label="Add to my wallet" onPress={() => setPhase('prompt')} />
        </>
      )}
      {phase === 'working' && <Progress steps={stepsExisting} go={go} />}
    </Screen>
  );
}
