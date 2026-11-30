import React from 'react';
import { Screen, T, Notice, Button, Box } from '../kit';

export default function J2CouldNotVerify({ go }: { go: (id: string) => void }) {
  return (
    <Screen>
      <Notice icon="alert-triangle" title="We couldn’t verify this invite">
        <T center muted>We couldn’t confirm who it came from. It may have been changed or copied wrongly, so we haven’t shown it.</T>
      </Notice>
      <Box style={{ padding: 12 }}><T s="small">Ask the person who sent it for a new link. Don’t enter details anywhere else.</T></Box>
      <Button label="Close" kind="secondary" onPress={() => go('back')} />
    </Screen>
  );
}
