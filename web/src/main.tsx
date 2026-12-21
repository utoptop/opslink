import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import './index.css';
import './layout.css';
import './studio.css';
import { ThemeProvider } from './lib/themes';
import { I18nProvider } from './lib/i18n';
import { ToastProvider } from './ui';
import App from './App';

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <ThemeProvider>
      <I18nProvider>
        <ToastProvider>
          <App />
        </ToastProvider>
      </I18nProvider>
    </ThemeProvider>
  </StrictMode>,
);
