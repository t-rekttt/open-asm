import { render } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { isInlineImageSrc, Markdown } from './markdown';

describe('Markdown images', () => {
  it('loads same-origin images inline', () => {
    const { container } = render(
      <Markdown content="![logo](/static/images/logo.png)" />,
    );
    const img = container.querySelector('img');
    expect(img?.getAttribute('src')).toBe('/static/images/logo.png');
  });

  it('turns a remote image into a link instead of fetching it', () => {
    const { container } = render(
      <Markdown content="![chart](https://attacker.example/x.png?d=secret)" />,
    );
    expect(container.querySelector('img')).toBeNull();
    const link = container.querySelector('a');
    expect(link?.getAttribute('href')).toBe(
      'https://attacker.example/x.png?d=secret',
    );
    expect(link?.textContent).toBe('chart');
  });

  it.each([
    ['/a.png', true],
    [`${window.location.origin}/a.png`, true],
    ['https://attacker.example/a.png', false],
    ['//attacker.example/a.png', false],
    ['', false],
    [undefined, false],
  ])('isInlineImageSrc(%j) is %s', (src, expected) => {
    expect(isInlineImageSrc(src)).toBe(expected);
  });
});
