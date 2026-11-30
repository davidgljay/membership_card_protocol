import React, { useState } from 'react';
import { View, Text, Pressable, ScrollView, StyleSheet, ViewStyle, Animated, PanResponder, TextInput } from 'react-native';
import { FULL } from './testmode';
import { useRef } from 'react';
import { Feather, MaterialCommunityIcons } from '@expo/vector-icons';
import { ink, pencil, faint, paper, wash, font, size, line } from './theme';

// Every component uses only React Native primitives, so screens port to React Native unchanged.

export function T({ children, s = 'body', muted, center, style, numberOfLines }: { children: React.ReactNode; s?: keyof typeof size; muted?: boolean; center?: boolean; style?: any; numberOfLines?: number }) {
  return <Text numberOfLines={numberOfLines} style={[{ fontFamily: font, fontSize: size[s], color: muted ? pencil : ink, textAlign: center ? 'center' : 'left', lineHeight: size[s] * 1.3 }, style]}>{children}</Text>;
}

export function Screen({ children, header, overlay }: { children: React.ReactNode; header?: React.ReactNode; overlay?: React.ReactNode }) {
  return (
    <View style={[k.phone, FULL && k.full]}>
      <View style={k.draft}><T s="small" muted>DRAFT</T></View>
      {header}
      <ScrollView contentContainerStyle={{ padding: 18, gap: 16 }}>{children}</ScrollView>
      {overlay}
    </View>
  );
}

// Mimics the iPhone's own passkey sheet and Face ID scan. Drawn by the phone, not the wallet.
export function FaceIdSheet({ title, account, onDone, onCancel, signIn }: { title: string; account: string; onDone: () => void; onCancel: () => void; signIn?: boolean }) {
  const [scanning, setScanning] = useState(false);
  React.useEffect(() => {
    if (!scanning) return;
    const t = setTimeout(onDone, 1100);
    return () => clearTimeout(t);
  }, [scanning]);
  return (
    <View style={k.dim}>
      {scanning ? (
        <View style={k.faceBox}>
          <MaterialCommunityIcons name="face-recognition" size={64} color={paper} />
          <Text style={{ color: paper, fontSize: 15, marginTop: 10 }}>Face ID</Text>
        </View>
      ) : (
        <View style={k.sheet}>
          <View style={{ flexDirection: 'row', alignItems: 'center' }}>
            <View style={{ flex: 1 }} />
            <Pressable onPress={onCancel} style={k.close}><Feather name="x" size={16} color={pencil} /></Pressable>
          </View>
          <MaterialCommunityIcons name="face-recognition" size={44} color={ink} style={{ alignSelf: 'center' }} />
          <Text style={k.sysTitle}>{title}</Text>
          <Text style={k.sysBody}>{signIn ? `Use Face ID to continue as “${account}”.` : `A passkey for “${account}” will be saved in your iCloud Keychain and available on all your devices.`}</Text>
          <Pressable onPress={() => setScanning(true)} style={k.sysBtn}><Text style={{ color: paper, fontSize: 17, fontWeight: '600' }}>Continue</Text></Pressable>
          <Text style={{ textAlign: 'center', color: pencil, fontSize: 15 }}>Other Options</Text>
        </View>
      )}
    </View>
  );
}

export function Header({ title, back, onBack, icons, onIcon }: { title?: string; back?: string; onBack?: () => void; icons?: boolean; onIcon?: (which: 'messages' | 'settings') => void }) {
  return (
    <View style={k.header}>
      <View style={{ flex: 1 }}>
        {back ? <Pressable onPress={onBack}><T muted>{'< '}{back}</T></Pressable> : <T s="title">{title}</T>}
      </View>
      {icons && (
        <View style={{ flexDirection: 'row', gap: 10 }}>
          <Icon name="inbox" label="Messages" badge={2} onPress={() => onIcon?.('messages')} />
          <Icon name="settings" label="Settings" onPress={() => onIcon?.('settings')} />
        </View>
      )}
    </View>
  );
}

function Icon({ name, label, onPress, badge }: { name: 'inbox' | 'settings'; label: string; onPress?: () => void; badge?: number }) {
  return (
    <Pressable onPress={onPress} accessibilityLabel={badge ? `${label}, ${badge} new` : label} style={k.icon}>
      <Feather name={name} size={20} color={ink} />
      {badge ? <View style={k.iconBadge}><Text style={{ color: paper, fontSize: 11, fontWeight: '700' }}>{badge}</Text></View> : null}
    </Pressable>
  );
}

// A card drawn like a physical card (credit-card proportions), at most a third of the screen.
export function PhysicalCard({ community, type, holder, granter, onGranter, onVerified, onInfo, fine, fineOpen }: {
  community: string; type: string; holder?: string; granter: string;
  onGranter?: () => void; onVerified?: () => void; onInfo?: () => void;
  fine?: { label: string; value?: string }[];
  fineOpen?: boolean; // on a screen dedicated to this card, show the fine print in full with no toggle
}) {
  const [opened, setOpen] = useState(false);
  const open = fineOpen || opened;
  return (
    <View style={k.pcard}>
      <View style={{ flexDirection: 'row', alignItems: 'center', gap: 12 }}>
        <View style={k.logo}><T s="small" muted>logo</T></View>
        <View style={{ flex: 1 }}>
          <T s="title">{community}</T>
          <T muted>{type}</T>
        </View>
      </View>
      <View style={{ flex: 1, justifyContent: 'flex-end' }}>
        {holder ? <T s="title" style={{ letterSpacing: 1 }}>{holder}</T> : <T muted>Your name goes here</T>}
      </View>
      {fine ? (
        <Pressable disabled={fineOpen} onPress={() => setOpen(!opened)} accessibilityLabel="About this card">
          {open ? (
            <View style={{ gap: 2 }}>
              {fine.map((f) => (
                <View key={f.label} style={{ flexDirection: 'row', gap: 6 }}>
                  <T s="small" muted style={{ flex: 1 }}>{f.label}</T>
                  {f.value ? <T s="small" muted>{f.value}</T> : null}
                </View>
              ))}
              {fineOpen ? null : <T s="small" muted style={{ textDecorationLine: 'underline' }}>Show less</T>}
            </View>
          ) : (
            <T s="small" muted numberOfLines={1} style={{ textDecorationLine: 'underline' }}>
              {fine.map((f) => (f.value ? `${f.label} ${f.value}` : f.label)).join(' · ')}
            </T>
          )}
        </Pressable>
      ) : null}
      <View style={k.pfoot}>
        <View style={{ flexDirection: 'row', alignItems: 'center', gap: 6, flex: 1, flexWrap: 'wrap' }}>
          <Pressable onPress={onVerified} style={{ flexDirection: 'row', alignItems: 'center', gap: 4 }}>
            <Feather name="check-circle" size={16} color={ink} />
            <T s="small" style={{ textDecorationLine: onVerified ? 'underline' : 'none' }}>Verified</T>
          </Pressable>
          <T s="small" muted>·</T>
          <Pressable onPress={onGranter}><T s="small" style={{ textDecorationLine: 'underline' }}>{granter}</T></Pressable>
        </View>
        {onInfo ? <Pressable onPress={onInfo}><T s="small" style={{ textDecorationLine: 'underline' }}>Info & history</T></Pressable> : null}
      </View>
    </View>
  );
}

// A vertical sequence of linked steps, used for "How we know this card is real".
export function TrustSteps({ steps }: { steps: { title: string; detail: string; onPress?: () => void; trusted?: boolean }[] }) {
  return (
    <View>
      {steps.map((st, i) => (
        <View key={st.title} style={{ flexDirection: 'row', gap: 12 }}>
          <View style={{ alignItems: 'center', width: 22 }}>
            <View style={[k.dot, { marginTop: 6 }, st.trusted && { backgroundColor: ink }]} />
            {i < steps.length - 1 ? <View style={{ flex: 1, width: line, backgroundColor: ink, marginVertical: 2 }} /> : null}
          </View>
          <Pressable onPress={st.onPress} style={{ flex: 1, paddingBottom: 14 }}>
            <T style={{ textDecorationLine: st.onPress ? 'underline' : 'none' }}>{st.title}</T>
            <T s="small" muted>{st.detail}</T>
          </Pressable>
        </View>
      ))}
    </View>
  );
}

export function HistoryItem({ date, title, detail }: { date: string; title: string; detail?: string }) {
  return (
    <View style={{ flexDirection: 'row', gap: 12, paddingVertical: 10, borderBottomWidth: 1, borderColor: faint }}>
      <T s="small" muted style={{ width: 52 }}>{date}</T>
      <View style={{ flex: 1 }}>
        <T>{title}</T>
        {detail ? <T s="small" muted>{detail}</T> : null}
      </View>
    </View>
  );
}

export function Box({ children, style, dashed }: { children?: React.ReactNode; style?: ViewStyle; dashed?: boolean }) {
  return <View style={[k.box, dashed && { borderStyle: 'dashed' }, style]}>{children}</View>;
}

export function Placeholder({ h = 80, label }: { h?: number; label?: string }) {
  return (
    <View style={[k.ph, { height: h }]}>
      <View style={[k.diag, { transform: [{ rotate: '20deg' }] }]} />
      <View style={[k.diag, { transform: [{ rotate: '-20deg' }] }]} />
      {label ? <T s="small" muted>{label}</T> : null}
    </View>
  );
}

export function CardTile({ type, community, title }: { type: string; community: string; title?: string }) {
  return (
    <Box style={{ padding: 16, gap: 6, backgroundColor: wash, borderRadius: 14 }}>
      <View style={{ flexDirection: 'row', alignItems: 'center', gap: 12 }}>
        <View style={k.logo}><T s="small" muted>logo</T></View>
        <View style={{ flex: 1 }}>
          <T s="title">{community}</T>
          <T muted>{type}{title ? ` · ${title}` : ''}</T>
        </View>
      </View>
    </Box>
  );
}

export function Verified({ text }: { text: string }) {
  return (
    <View style={{ flexDirection: 'row', alignItems: 'center', gap: 8 }}>
      <View style={k.check}><T s="small">✓</T></View>
      <T style={{ flex: 1 }}><T style={{ textDecorationLine: 'underline' }}>Verified</T>{' · '}{text}</T>
    </View>
  );
}

export function SiteTile({ name, note, onPress }: { name: string; note?: string; onPress?: () => void }) {
  return (
    <Pressable onPress={onPress}>
      <Box style={{ flexDirection: 'row', gap: 12, padding: 10, alignItems: 'center' }}>
        <View style={{ width: 64 }}><Placeholder h={52} /></View>
        <View style={{ flex: 1 }}>
          <T>{name}</T>
          {note ? <T s="small" muted>{note}</T> : null}
        </View>
        <T muted>{'>'}</T>
      </Box>
    </Pressable>
  );
}

// "What this card unlocks" as a grid of app-style icons. An optional last tile adds a resource.
export function AppGrid({ items, onAdd }: { items: { name: string; external?: boolean; onPress?: () => void }[]; onAdd?: () => void }) {
  return (
    <View style={{ flexDirection: 'row', flexWrap: 'wrap', rowGap: 14 }}>
      {items.map((it) => (
        <Pressable key={it.name} onPress={it.onPress} style={{ width: '25%', alignItems: 'center', gap: 6 }}>
          <View style={k.appIcon}>
            <View style={{ flex: 1, borderRadius: 13, overflow: 'hidden' }}><Placeholder h={60} /></View>
          </View>
          <T s="small" center numberOfLines={2} style={{ width: 80 }}>{it.name}</T>
        </Pressable>
      ))}
      {onAdd ? (
        <Pressable onPress={onAdd} style={{ width: '25%', alignItems: 'center', gap: 6 }}>
          <View style={k.addIcon}><Feather name="plus" size={28} color={ink} /></View>
          <T s="small" center numberOfLines={2} style={{ width: 80 }}>Add a resource</T>
        </Pressable>
      ) : null}
    </View>
  );
}

// Big centered message for outcomes and errors.
export function Notice({ icon, title, children }: { icon: React.ComponentProps<typeof Feather>['name']; title: string; children?: React.ReactNode }) {
  return (
    <View style={{ alignItems: 'center', gap: 10, paddingVertical: 20 }}>
      <View style={k.noticeIcon}><Feather name={icon} size={30} color={ink} /></View>
      <T s="title" center>{title}</T>
      {children}
    </View>
  );
}

// Stand-in for the phone's own system prompt (Face ID, fingerprint), which the app doesn't draw.
export function SystemSheet({ title, detail, action, onAction, onCancel }: { title: string; detail: string; action: string; onAction: () => void; onCancel: () => void }) {
  return (
    <Box dashed style={{ padding: 16, gap: 10, backgroundColor: wash }}>
      <T s="small" muted center>PHONE’S OWN PROMPT</T>
      <T center>{title}</T>
      <T s="small" muted center>{detail}</T>
      <Button label={action} onPress={onAction} />
      <Button label="Cancel" kind="quiet" onPress={onCancel} />
    </Box>
  );
}

// A compact card for lists (My Cards, choosing a card).
export function MiniCard({ community, type, onPress, selected }: { community: string; type: string; onPress?: () => void; selected?: boolean }) {
  return (
    <Pressable onPress={onPress} style={[k.mini, selected && { borderWidth: 3 }]}>
      <View style={[k.logo, { width: 40, height: 40 }]}><T s="small" muted>logo</T></View>
      <View style={{ flex: 1 }}><T>{community}</T><T s="small" muted>{type}</T></View>
      {selected !== undefined ? <Feather name={selected ? 'check-circle' : 'circle'} size={20} color={ink} /> : <T muted>{'>'}</T>}
    </Pressable>
  );
}

// Like a phone wallet: all cards stacked, each one's top strip showing and the last in full.
// Tap any card to open it.
type StackCard = { community: string; type: string; holder: string; granter: string };
export function CardStack({ cards, onPress }: { cards: StackCard[]; onPress: (i: number) => void }) {
  return (
    <View>
      {cards.map((cd, i) => (
        <Pressable key={cd.community + cd.type} onPress={() => onPress(i)} style={{ marginTop: i === 0 ? 0 : -138, zIndex: i }}>
          <View pointerEvents="none"><PhysicalCard {...cd} /></View>
        </Pressable>
      ))}
    </View>
  );
}

// Search box for the wallet.
export function SearchBar({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  return (
    <View style={{ flexDirection: 'row', alignItems: 'center', gap: 8, borderWidth: line, borderColor: ink, borderRadius: 22, paddingHorizontal: 14, paddingVertical: 8 }}>
      <Feather name="search" size={18} color={pencil} />
      <TextInput value={value} onChangeText={onChange} placeholder="Search your cards" placeholderTextColor={faint}
        style={{ flex: 1, fontFamily: font, fontSize: size.body, color: ink } as any} />
    </View>
  );
}

// A group that opens and closes, for messages clustered by card.
export function Cluster({ title, subtitle, count, startOpen, children }: { title: string; subtitle?: string; count: number; startOpen?: boolean; children: React.ReactNode }) {
  const [open, setOpen] = useState(!!startOpen);
  return (
    <View style={{ borderWidth: line, borderColor: ink, borderRadius: 10, overflow: 'hidden' }}>
      <Pressable onPress={() => setOpen(!open)} style={{ flexDirection: 'row', alignItems: 'center', gap: 10, padding: 12, backgroundColor: wash }}>
        <View style={[k.logo, { width: 32, height: 32 }]}><T s="small" muted>·</T></View>
        <View style={{ flex: 1 }}><T>{title}</T>{subtitle ? <T s="small" muted>{subtitle}</T> : null}</View>
        <T s="small" muted>{count}</T>
        <Feather name={open ? 'chevron-up' : 'chevron-down'} size={18} color={ink} />
      </Pressable>
      {open ? <View>{children}</View> : null}
    </View>
  );
}

// One message in a list: the sender card and the truncated text are separate tap targets.
export function MessageRow({ from, title, community, text, when, onSender, onOpen, announcement, unread }: { from: string; title: string; community: string; text: string; when: string; onSender?: () => void; onOpen?: () => void; announcement?: boolean; unread?: boolean }) {
  return (
    <View style={{ padding: 12, gap: 4, borderTopWidth: 1, borderColor: faint }}>
      <View style={{ flexDirection: 'row', alignItems: 'center', gap: 6 }}>
        {unread ? <View accessibilityLabel="New" style={k.unread} /> : null}
        <Pressable onPress={onSender} style={[k.chip, { flexShrink: 1 }]}>
          <Feather name="check-circle" size={12} color={ink} />
          <T s="small" numberOfLines={1}>{from} · {announcement ? community : title}</T>
        </Pressable>
        <View style={{ flex: 1 }} />
        <T s="small" muted={!unread}>{unread ? 'New · ' : ''}{when}</T>
      </View>
      <Pressable onPress={onOpen}><T numberOfLines={2} muted={!unread}>{text}</T></Pressable>
    </View>
  );
}

// A sender's card shown in full for someone you share no community with: who they are and how we know.
export function SenderCard({ org, title, name, path, onPress }: { org: string; title: string; name: string; path: string[]; onPress?: () => void }) {
  return (
    <Pressable onPress={onPress} style={{ borderWidth: 2, borderColor: ink, borderRadius: 10, backgroundColor: wash, padding: 12, gap: 6 }}>
      <View style={{ flexDirection: 'row', alignItems: 'center', gap: 10 }}>
        <View style={[k.logo, { width: 40, height: 40 }]}><T s="small" muted>logo</T></View>
        <View style={{ flex: 1 }}>
          <T s="title">{org}</T>
          <T>{title} · {name}</T>
        </View>
      </View>
      <View style={{ flexDirection: 'row', alignItems: 'center', gap: 6, borderTopWidth: 1, borderColor: faint, paddingTop: 6 }}>
        <Feather name="check-circle" size={16} color={ink} />
        <T s="small" style={{ flex: 1 }}><T s="small" style={{ textDecorationLine: 'underline' }}>Verified</T> through {path.join(' › ')}</T>
      </View>
    </Pressable>
  );
}

export function Field({ label, placeholder }: { label: string; placeholder: string }) {
  return (
    <View style={{ gap: 4 }}>
      <T s="small" muted>{label}</T>
      <Box style={{ padding: 12 }}><T muted>{placeholder}</T></Box>
    </View>
  );
}

// A real text box, in the sketch style.
export function Input({ value, onChange, placeholder }: { value: string; onChange: (v: string) => void; placeholder?: string }) {
  return <TextInput value={value} onChangeText={onChange} placeholder={placeholder} placeholderTextColor={faint}
    style={{ fontFamily: font, fontSize: size.body, color: ink, borderWidth: line, borderColor: ink, borderRadius: 10, padding: 12 } as any} />;
}

// Pick a name you've used before, or type a new one. Names are chosen per card and never verified.
export function NamePicker({ names, value, onChange, prompt, note = 'Only people at this community see it. You can change it any time.' }: { names: string[]; value: string; onChange: (v: string) => void; prompt: string; note?: string }) {
  const [custom, setCustom] = useState(names.length === 0);
  return (
    <View style={{ gap: 8 }}>
      <T>{prompt}</T>
      {names.length > 0 && (
        <View style={{ flexDirection: 'row', flexWrap: 'wrap', gap: 8 }}>
          {names.map((n) => (
            <Pressable key={n} onPress={() => { setCustom(false); onChange(n); }} style={[k.pill, !custom && value === n && { backgroundColor: ink }]}>
              <T s="small" style={{ color: !custom && value === n ? paper : ink }}>{n}</T>
            </Pressable>
          ))}
          <Pressable onPress={() => { setCustom(true); onChange(''); }} style={[k.pill, custom && { backgroundColor: ink }]}>
            <T s="small" style={{ color: custom ? paper : ink }}>Use a new name</T>
          </Pressable>
        </View>
      )}
      {custom && <Input value={value} onChange={onChange} placeholder="Your name" />}
      <T s="small" muted>{note}</T>
    </View>
  );
}

export function Button({ label, onPress, kind = 'primary' }: { label: string; onPress?: () => void; kind?: 'primary' | 'secondary' | 'quiet' }) {
  const st = kind === 'primary' ? k.btnP : kind === 'secondary' ? k.btnS : k.btnQ;
  return (
    <Pressable onPress={onPress} style={st}>
      <T center style={{ color: kind === 'primary' ? paper : ink }}>{label}</T>
    </Pressable>
  );
}

export function Row({ label, value, onPress }: { label: string; value?: string; onPress?: () => void }) {
  return (
    <Pressable onPress={onPress} style={k.row}>
      <T style={{ flex: 1 }}>{label}</T>
      {value ? <T muted>{value}</T> : null}
      {onPress ? <T muted>{'  >'}</T> : null}
    </Pressable>
  );
}

export function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <View style={{ gap: 8 }}>
      <T s="small" muted>{title.toUpperCase()}</T>
      {children}
    </View>
  );
}

export function Banner({ children }: { children: React.ReactNode }) {
  return <Box dashed style={{ padding: 12 }}><T s="small">{children}</T></Box>;
}

export function Steps({ items, current }: { items: string[]; current: number }) {
  return (
    <View style={{ gap: 6 }}>
      {items.map((it, i) => (
        <View key={it} style={{ flexDirection: 'row', gap: 10, alignItems: 'center' }}>
          <View style={[k.dot, i < current && { backgroundColor: ink }, i === current && { borderWidth: 3 }]} />
          <T muted={i > current}>{it}</T>
        </View>
      ))}
    </View>
  );
}

const k = StyleSheet.create({
  full: { width: '100%', height: '100%', borderWidth: 0, borderRadius: 0 },
  phone: { width: 390, height: 780, borderWidth: 2, borderColor: ink, borderRadius: 36, backgroundColor: paper, overflow: 'hidden' },
  draft: { position: 'absolute', top: 10, right: 22, zIndex: 2, borderWidth: line, borderColor: faint, paddingHorizontal: 6, borderRadius: 4, transform: [{ rotate: '6deg' }] },
  header: { flexDirection: 'row', alignItems: 'center', paddingHorizontal: 18, paddingTop: 40, paddingBottom: 10, borderBottomWidth: line, borderColor: ink },
  icon: { width: 40, height: 36, alignItems: 'center', justifyContent: 'center' },
  pcard: { minHeight: 214, borderWidth: 2, borderColor: ink, borderRadius: 10, backgroundColor: wash, padding: 16, gap: 8 },
  pfoot: { flexDirection: 'row', alignItems: 'center', gap: 8, borderTopWidth: 1, borderColor: faint, paddingTop: 8 },
  box: { borderWidth: line, borderColor: ink, borderRadius: 10, backgroundColor: paper },
  ph: { borderWidth: line, borderColor: faint, borderRadius: 6, overflow: 'hidden', alignItems: 'center', justifyContent: 'center', backgroundColor: wash },
  diag: { position: 'absolute', width: '140%', height: 1, backgroundColor: faint },
  logo: { width: 52, height: 52, borderRadius: 26, borderWidth: line, borderColor: ink, alignItems: 'center', justifyContent: 'center', backgroundColor: paper },
  check: { width: 24, height: 24, borderRadius: 12, borderWidth: line, borderColor: ink, alignItems: 'center', justifyContent: 'center' },
  appIcon: { width: 62, height: 62, borderRadius: 14, borderWidth: line, borderColor: ink, overflow: 'visible', backgroundColor: paper },
  badge: { position: 'absolute', right: -6, top: -6, width: 20, height: 20, borderRadius: 10, borderWidth: line, borderColor: ink, backgroundColor: paper, alignItems: 'center', justifyContent: 'center' },
  noticeIcon: { width: 64, height: 64, borderRadius: 32, borderWidth: line, borderColor: ink, alignItems: 'center', justifyContent: 'center' },
  mini: { flexDirection: 'row', alignItems: 'center', gap: 12, padding: 12, borderWidth: line, borderColor: ink, borderRadius: 10, backgroundColor: wash },
  chip: { flexDirection: 'row', alignItems: 'center', gap: 4, borderWidth: 1, borderColor: ink, borderRadius: 6, paddingHorizontal: 6, paddingVertical: 1, backgroundColor: wash },
  pill: { borderWidth: line, borderColor: ink, borderRadius: 16, paddingHorizontal: 12, paddingVertical: 4 },
  pageDot: { width: 8, height: 8, borderRadius: 4, borderWidth: 1, borderColor: ink },
  dim: { position: 'absolute', left: 0, right: 0, top: 0, bottom: 0, backgroundColor: 'rgba(0,0,0,0.35)', justifyContent: 'flex-end', alignItems: 'center', zIndex: 10 },
  sheet: { alignSelf: 'stretch', backgroundColor: paper, borderTopLeftRadius: 22, borderTopRightRadius: 22, padding: 20, paddingBottom: 34, gap: 12 },
  close: { width: 28, height: 28, borderRadius: 14, backgroundColor: wash, alignItems: 'center', justifyContent: 'center' },
  sysTitle: { fontSize: 20, fontWeight: '600', color: ink, textAlign: 'center' },
  sysBody: { fontSize: 14, color: pencil, textAlign: 'center' },
  sysBtn: { backgroundColor: ink, borderRadius: 14, paddingVertical: 14, alignItems: 'center' },
  faceBox: { position: 'absolute', top: 290, width: 150, height: 150, borderRadius: 26, backgroundColor: 'rgba(40,40,40,0.92)', alignItems: 'center', justifyContent: 'center' },
  addIcon: { width: 62, height: 62, borderRadius: 31, borderWidth: line, borderColor: ink, borderStyle: 'dashed', alignItems: 'center', justifyContent: 'center' },
  iconBadge: { position: 'absolute', top: 0, right: 2, minWidth: 17, height: 17, borderRadius: 9, backgroundColor: ink, alignItems: 'center', justifyContent: 'center', paddingHorizontal: 3 },
  unread: { width: 9, height: 9, borderRadius: 5, backgroundColor: ink },
  btnP: { backgroundColor: ink, borderRadius: 12, paddingVertical: 12 },
  btnS: { borderWidth: line, borderColor: ink, borderRadius: 12, paddingVertical: 12 },
  btnQ: { paddingVertical: 8 },
  row: { flexDirection: 'row', alignItems: 'center', paddingVertical: 12, borderBottomWidth: 1, borderColor: faint },
  dot: { width: 14, height: 14, borderRadius: 7, borderWidth: line, borderColor: ink },
});
