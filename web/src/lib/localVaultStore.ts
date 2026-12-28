import { VaultEnvelope } from "../types";

const DB_NAME = "havelock-vault";
const DB_VERSION = 1;
const STORE_NAME = "encrypted-vaults";
const LOCAL_VAULT_ID = "primary";

const openDatabase = (): Promise<IDBDatabase> =>
  new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, DB_VERSION);

    request.onupgradeneeded = () => {
      const database = request.result;
      if (!database.objectStoreNames.contains(STORE_NAME)) {
        database.createObjectStore(STORE_NAME);
      }
    };

    request.onerror = () => reject(request.error);
    request.onsuccess = () => resolve(request.result);
  });

export const saveLocalEnvelope = async (
  envelope: VaultEnvelope
): Promise<void> => {
  const database = await openDatabase();
  await new Promise<void>((resolve, reject) => {
    const transaction = database.transaction(STORE_NAME, "readwrite");
    const store = transaction.objectStore(STORE_NAME);
    store.put(envelope, LOCAL_VAULT_ID);
    transaction.oncomplete = () => resolve();
    transaction.onerror = () => reject(transaction.error);
  });
  database.close();
};

export const loadLocalEnvelope = async (): Promise<VaultEnvelope | null> => {
  const database = await openDatabase();
  const envelope = await new Promise<VaultEnvelope | null>((resolve, reject) => {
    const transaction = database.transaction(STORE_NAME, "readonly");
    const store = transaction.objectStore(STORE_NAME);
    const request = store.get(LOCAL_VAULT_ID);
    request.onsuccess = () => resolve((request.result as VaultEnvelope) ?? null);
    request.onerror = () => reject(request.error);
  });
  database.close();
  return envelope;
};

export const clearLocalEnvelope = async (): Promise<void> => {
  const database = await openDatabase();
  await new Promise<void>((resolve, reject) => {
    const transaction = database.transaction(STORE_NAME, "readwrite");
    const store = transaction.objectStore(STORE_NAME);
    store.delete(LOCAL_VAULT_ID);
    transaction.oncomplete = () => resolve();
    transaction.onerror = () => reject(transaction.error);
  });
  database.close();
};
