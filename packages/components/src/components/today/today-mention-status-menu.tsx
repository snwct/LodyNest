import {
  AlarmClock,
  ArrowUpCircle,
  CheckCircle2,
  Mail,
  MailOpen,
  RefreshCw,
  Timer,
  Unlink,
} from 'lucide-react';
import { useContext, useEffect, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useAtomValue } from 'jotai';
import { usePlatform } from '@lody/platform/react';
import { getServerNow, getSessionRoomId, type SessionId } from '@lody/shared';
import { userAtom } from '@/atoms';
import { sessionMetaAtomFamily } from '@/atoms/doc-meta';
import { useStatusViewWritable } from '@/hooks/use-status-view-writable';
import { useOrganization } from '@/hooks/useOrganization';
import {
  useVisibleLocalProjectKeySet,
  useVisibleMachineIdSet,
} from '@/hooks/use-visible-session-metas';
import { isSessionEditableToUser } from '@/lib/session-visibility';
import { Menu } from '@lody/ui/menu';
import {
  CustomSnoozeDialog,
  type CustomSnoozeDialogTarget,
} from '@/components/sidebar-status-snooze-dialog';
import { useSessionActions } from '@/hooks/use-session-actions';
import { buildSnoozePresets, type SnoozePresetId } from '@lody/shared';
import { toast } from '@/lib/toast';
import { useTodayEditor } from './editor/today-editor-context';
import type { TodayActiveNode } from './editor/today-editor-controller';
import { useTodaySessionDisplay } from './today-session-mention';
import { TodayMobileContext } from './outline.stylex';
import { TodayMobileSessionMentionSheet } from './today-mobile-chrome';

/** What the status menu writes: the sidebar's own session metadata actions. */
export type TodayMentionStatusActions = {
  markRead(sessionId: SessionId, lastMessageAt: number | null): Promise<void> | void;
  markUnread(sessionId: SessionId): Promise<void> | void;
  snooze(sessionId: SessionId, snoozedUntil: number): Promise<void> | void;
  settle(sessionId: SessionId): Promise<void> | void;
  moveToFocus(sessionId: SessionId): Promise<void> | void;
};

/** The status menu wired to `useSessionActions`, as the sidebar's row menu is. */
export function TodayMentionStatusMenuHost() {
  const state = useTodayMentionMenuState();
  if (!state.target && !state.mobileTarget && !state.custom) return null;
  return <TodayMentionStatusMenuWired state={state} />;
}

function TodayMentionStatusMenuWired(props: { state: TodayMentionMenuState }) {
  const actions = useSessionActions();
  const wired = useMemo<TodayMentionStatusActions>(
    () => ({
      markRead: (id, lastMessageAt) => actions.markSessionRead(id, lastMessageAt),
      markUnread: (id) => actions.markSessionUnread(id),
      snooze: (id, until) => actions.snoozeSession(id, until),
      settle: (id) => actions.settleSession(id),
      moveToFocus: (id) => actions.moveSessionToFocus(id),
    }),
    [actions]
  );
  return <TodayMentionStatusMenuView state={props.state} actions={wired} />;
}

/**
 * The menu a mention's status icon opens (or Alt+Enter on a selected mention):
 * Mark as read/unread, Later (presets and custom time), Done, and Move to
 * Focus while Later or Done. Behavior: specs/today-outline.md (Conversation
 * mentions).
 */
export function TodayMentionStatusMenu(props: { actions: TodayMentionStatusActions }) {
  const state = useTodayMentionMenuState();
  return <TodayMentionStatusMenuView state={state} actions={props.actions} />;
}

function useTodayMentionMenuState() {
  const controller = useTodayEditor();
  const mobile = useContext(TodayMobileContext);
  const [target, setTarget] = useState<{
    sessionId: SessionId;
    anchor: HTMLElement;
    start?: number;
    location: TodayActiveNode | null;
  } | null>(null);
  const [mobileTarget, setMobileTarget] = useState<{
    sessionId: SessionId;
    start?: number;
    location: TodayActiveNode | null;
  } | null>(null);
  const [custom, setCustom] = useState<CustomSnoozeDialogTarget | null>(null);
  useEffect(() => {
    if (!controller) return undefined;
    controller.onMentionMenu = (sessionId, anchor, start) => {
      const location = controller.resolveMentionLocation(anchor);
      if (mobile) {
        if (controller.getActive()) controller.deactivate();
        setMobileTarget({ sessionId: sessionId as SessionId, start, location });
      } else {
        setTarget({ sessionId: sessionId as SessionId, anchor, start, location });
      }
    };
    controller.onSessionMentionTap = mobile
      ? (sessionId, anchor, mode, start) => {
          if (mode === 'edit') {
            controller.selectMentionInEditor(sessionId, start);
          } else {
            setMobileTarget({
              sessionId: sessionId as SessionId,
              start,
              location: controller.resolveMentionLocation(anchor),
            });
          }
        }
      : null;
    return () => {
      controller.onMentionMenu = null;
      controller.onSessionMentionTap = null;
    };
  }, [controller, mobile]);
  return {
    controller,
    mobile,
    target,
    setTarget,
    mobileTarget,
    setMobileTarget,
    custom,
    setCustom,
  };
}

type TodayMentionMenuState = ReturnType<typeof useTodayMentionMenuState>;

function TodayMentionStatusMenuView(props: {
  state: TodayMentionMenuState;
  actions: TodayMentionStatusActions;
}) {
  const {
    controller,
    mobile,
    target,
    setTarget,
    mobileTarget,
    setMobileTarget,
    custom,
    setCustom,
  } = props.state;
  if (mobile) {
    return mobileTarget ? (
      <TodayMobileSessionMentionHost
        sessionId={mobileTarget.sessionId}
        workspaceId={controller?.workspaceId ?? null}
        actions={props.actions}
        onOpenSession={(sessionId) => controller?.onOpenSession?.(sessionId)}
        onUnbind={
          controller && mobileTarget.location
            ? () =>
                controller.unbindSessionMention(
                  mobileTarget.location!.store,
                  mobileTarget.location!.nodeId,
                  { sessionId: mobileTarget.sessionId, start: mobileTarget.start }
                )
            : undefined
        }
        onRebind={
          controller?.onRequestBindSession && mobileTarget.location
            ? () =>
                controller.onRequestBindSession?.({
                  mode: 'rebind',
                  store: mobileTarget.location!.store,
                  nodeId: mobileTarget.location!.nodeId,
                  sessionId: mobileTarget.sessionId,
                  start: mobileTarget.start,
                })
            : undefined
        }
        onClose={() => setMobileTarget(null)}
      />
    ) : null;
  }
  return (
    <>
      {target ? (
        <TodayMentionStatusMenuContent
          key={`${target.location?.nodeId ?? ''}:${target.sessionId}:${target.start ?? ''}`}
          sessionId={target.sessionId}
          anchor={target.anchor}
          actions={props.actions}
          onUnbind={
            controller && target.location
              ? () =>
                  controller.unbindSessionMention(target.location!.store, target.location!.nodeId, {
                    sessionId: target.sessionId,
                    start: target.start,
                  })
              : undefined
          }
          onRebind={
            controller?.onRequestBindSession && target.location
              ? () =>
                  controller.onRequestBindSession?.({
                    mode: 'rebind',
                    store: target.location!.store,
                    nodeId: target.location!.nodeId,
                    sessionId: target.sessionId,
                    start: target.start,
                  })
              : undefined
          }
          onClose={() => setTarget(null)}
          onCustom={(title) => setCustom({ sessionId: target.sessionId, title })}
        />
      ) : null}
      <CustomSnoozeDialog
        target={custom}
        now={new Date(getServerNow())}
        onClose={() => setCustom(null)}
        onConfirm={(sessionId, until) => run(props.actions.snooze(sessionId as SessionId, until))}
      />
    </>
  );
}

function run(result: Promise<void> | void) {
  void Promise.resolve(result).catch((error: unknown) => {
    toast.error(error instanceof Error ? error.message : String(error));
  });
}

function TodayMentionStatusMenuContent(props: {
  sessionId: SessionId;
  anchor: HTMLElement;
  actions: TodayMentionStatusActions;
  onUnbind?: () => void;
  onRebind?: () => void;
  onClose: () => void;
  onCustom: (title: string) => void;
}) {
  const { t } = useTranslation();
  const { sessionId, actions } = props;
  const display = useTodaySessionDisplay(sessionId);
  const hasBindingActions = !!props.onUnbind || !!props.onRebind;
  const unavailable =
    display.state === 'loading' || (display.state === 'missing' && !hasBindingActions);
  useEffect(() => {
    if (unavailable) props.onClose();
  }, [unavailable, props.onClose]);
  if (unavailable) return null;
  return (
    <Menu.Root
      open
      onOpenChange={(open, details) => {
        // Anchored without a trigger, Base UI reads its own Later submenu
        // opening as a sibling menu opening; that must not close it.
        if (!open && details.reason !== 'sibling-open') props.onClose();
      }}
    >
      <Menu.Content anchor={props.anchor} align="start" finalFocus={false}>
        {display.state === 'ok' ? (
          <>
            <TodayActiveMentionStatusItems
              sessionId={sessionId}
              display={display}
              actions={actions}
              onCustom={props.onCustom}
            />
            {hasBindingActions ? <Menu.Separator /> : null}
          </>
        ) : null}
        {props.onRebind ? (
          <Menu.Item
            icon={RefreshCw}
            onClick={() => {
              props.onClose();
              props.onRebind?.();
            }}
          >
            {t('today.rebindSession', 'Rebind conversation…')}
          </Menu.Item>
        ) : null}
        {props.onUnbind ? (
          <Menu.Item
            icon={Unlink}
            onClick={() => {
              props.onClose();
              props.onUnbind?.();
            }}
          >
            {t('today.unbindSession', 'Unbind conversation')}
          </Menu.Item>
        ) : null}
      </Menu.Content>
    </Menu.Root>
  );
}

function TodayActiveMentionStatusItems(props: {
  sessionId: SessionId;
  display: Extract<ReturnType<typeof useTodaySessionDisplay>, { state: 'ok' }>;
  actions: TodayMentionStatusActions;
  onCustom: (title: string) => void;
}) {
  const { t } = useTranslation();
  const { sessionId, display, actions } = props;
  const canManage = useCanManageSessionStatus(sessionId);
  const now = new Date(getServerNow());
  const laterLabel = t('sessions.contextMenu.snooze', 'Later');
  const presetLabel: Record<SnoozePresetId, string> = {
    oneHour: t('sessions.contextMenu.snoozeOneHour', 'In 1 hour'),
    laterToday: t('sessions.contextMenu.snoozeLaterToday', 'In 3 hours'),
    tomorrowMorning: t('sessions.contextMenu.snoozeTomorrowMorning', 'Tomorrow morning'),
    nextWeek: t('sessions.contextMenu.snoozeNextWeek', 'Next week'),
  };
  return (
    <>
      {display.unread ? (
        <Menu.Item
          icon={MailOpen}
          onClick={() => run(actions.markRead(sessionId, display.lastMessageAt))}
        >
          {t('today.markRead', 'Mark as read')}
        </Menu.Item>
      ) : (
        <Menu.Item icon={Mail} onClick={() => run(actions.markUnread(sessionId))}>
          {t('sessions.contextMenu.markUnread', 'Mark as unread')}
        </Menu.Item>
      )}
      {canManage ? (
        <Menu.Submenu>
          <Menu.SubmenuTrigger icon={AlarmClock}>
            {display.snoozeCountdown
              ? t('today.laterWithCountdown', '{{label}} · {{countdown}}', {
                  label: laterLabel,
                  countdown: display.snoozeCountdown,
                })
              : laterLabel}
          </Menu.SubmenuTrigger>
          <Menu.Content>
            {buildSnoozePresets(now).map((preset) => (
              <Menu.Item
                key={preset.id}
                shortcut={preset.countdown}
                onClick={() => run(actions.snooze(sessionId, preset.timestamp))}
              >
                {presetLabel[preset.id]}
              </Menu.Item>
            ))}
            <Menu.Separator />
            <Menu.Item icon={Timer} onClick={() => props.onCustom(display.title)}>
              {t('sessions.contextMenu.snoozeCustom', 'Custom time…')}
            </Menu.Item>
          </Menu.Content>
        </Menu.Submenu>
      ) : null}
      {canManage && display.group !== 'settled' ? (
        <Menu.Item icon={CheckCircle2} onClick={() => run(actions.settle(sessionId))}>
          {t('today.markDone', 'Done')}
        </Menu.Item>
      ) : null}
      {canManage && display.group !== 'focus' ? (
        <Menu.Item icon={ArrowUpCircle} onClick={() => run(actions.moveToFocus(sessionId))}>
          {t('sessions.contextMenu.moveToFocus', 'Move to Focus')}
        </Menu.Item>
      ) : null}
    </>
  );
}

function TodayMobileSessionMentionHost(props: {
  sessionId: SessionId;
  workspaceId: string | null;
  actions: TodayMentionStatusActions;
  onOpenSession: (sessionId: SessionId) => void;
  onUnbind?: () => void;
  onRebind?: () => void;
  onClose: () => void;
}) {
  const display = useTodaySessionDisplay(props.sessionId);
  if (display.state === 'ok') {
    return <TodayMobileActiveSessionMentionHost {...props} />;
  }
  return <TodayMobileSessionMentionSheet {...props} canManage={false} />;
}

function TodayMobileActiveSessionMentionHost(props: {
  sessionId: SessionId;
  workspaceId: string | null;
  actions: TodayMentionStatusActions;
  onOpenSession: (sessionId: SessionId) => void;
  onUnbind?: () => void;
  onRebind?: () => void;
  onClose: () => void;
}) {
  const canManage = useCanManageSessionStatus(props.sessionId);
  return <TodayMobileSessionMentionSheet {...props} canManage={canManage} />;
}

/**
 * Status actions write shared session metadata, so they are offered only where
 * the management guard would accept them: a writable member, a conversation
 * that is not archived, on a machine and project this member can edit.
 */
function useCanManageSessionStatus(sessionId: SessionId): boolean {
  const platform = usePlatform();
  const writable = useStatusViewWritable(useOrganization().role);
  const meta = useAtomValue(sessionMetaAtomFamily(getSessionRoomId(sessionId)));
  const userId = useAtomValue(userAtom)?.id ?? null;
  const { visibleMachineIds, ownedMachineIds, openLocalProjectMachineIds } =
    useVisibleMachineIdSet();
  const { visibleLocalProjectKeys } = useVisibleLocalProjectKeySet();
  if (!writable || !meta || meta.isArchived === true) return false;
  if (platform.kind === 'local') return true;
  return isSessionEditableToUser(
    meta,
    visibleMachineIds,
    visibleLocalProjectKeys,
    userId,
    ownedMachineIds,
    openLocalProjectMachineIds
  );
}
