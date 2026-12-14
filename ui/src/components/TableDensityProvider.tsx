/* eslint-disable react-refresh/only-export-components */
import { createContext, useContext, useState, type ReactNode } from 'react';

export type TableDensity = 'comfortable' | 'compact';
interface TableDensityContextValue { density: TableDensity; setDensity: (density: TableDensity) => void }

const TableDensityContext = createContext<TableDensityContextValue | undefined>(undefined);
const STORAGE_KEY = 'rdns_table_density';

function getInitialDensity(): TableDensity {
  try { return localStorage.getItem(STORAGE_KEY) === 'compact' ? 'compact' : 'comfortable'; }
  catch { return 'comfortable'; }
}

export function TableDensityProvider({ children }: { children: ReactNode }) {
  const [density, setDensityState] = useState<TableDensity>(getInitialDensity);
  const setDensity = (next: TableDensity) => {
    setDensityState(next);
    try { localStorage.setItem(STORAGE_KEY, next); } catch { /* keep preference for this session */ }
  };
  return <TableDensityContext.Provider value={{ density, setDensity }}>{children}</TableDensityContext.Provider>;
}

export function useTableDensity() {
  const context = useContext(TableDensityContext);
  if (!context) throw new Error('useTableDensity must be used within TableDensityProvider');
  return context;
}
