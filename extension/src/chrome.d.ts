declare const chrome: {
  runtime: {
    sendMessage: (message: unknown) => Promise<unknown>;
    onMessage: {
      addListener: (
        listener: (
          message: Record<string, string>,
          sender: { tab?: { id?: number; url?: string }; frameId?: number; origin?: string },
          sendResponse: (response: unknown) => void
        ) => boolean | void
      ) => void;
    };
    onStartup: { addListener: (listener: () => void) => void };
  };
  storage: {
    session: {
      get: (key: string) => Promise<Record<string, string>>;
      set: (items: Record<string, string>) => Promise<void>;
      remove: (key: string) => Promise<void>;
    };
    local: {
      get: (key: string | string[]) => Promise<Record<string, unknown>>;
      set: (items: Record<string, unknown>) => Promise<void>;
    };
  };
  tabs: {
    query: (query: { active?: boolean; currentWindow?: boolean }) => Promise<{ id?: number; url?: string }[]>;
  };
  scripting: {
    executeScript: (details: {
      target: { tabId: number };
      func: (username: string, password: string) => void;
      args: [string, string];
    }) => Promise<unknown>;
  };
  alarms: {
    create: (name: string, info: { periodInMinutes?: number; delayInMinutes?: number }) => Promise<void>;
    onAlarm: { addListener: (listener: (alarm: { name: string }) => void) => void };
  };
};
