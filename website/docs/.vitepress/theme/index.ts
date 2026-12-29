import DefaultTheme from 'vitepress/theme';
import type { Theme } from 'vitepress';
import LandingPage from './components/LandingPage.vue';
import ScreenshotFigure from './components/ScreenshotFigure.vue';
import './custom.css';

export default {
  extends: DefaultTheme,
  enhanceApp({ app }) {
    app.component('LandingPage', LandingPage);
    app.component('ScreenshotFigure', ScreenshotFigure);
  },
} satisfies Theme;
