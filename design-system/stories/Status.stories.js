export default { id: 'status', title: '部品/重要度と状態' };

const badges = entries => entries.map(([level, label]) =>
  `<span class="badge badge-${level}">${label}</span>`).join('');

export const Badges = {
  name: '重要度と処理状況',
  render: () => `
    <h1>重要度と処理状況</h1>
    <section class="card">
      <h2>検出元の重要度</h2>
      <p class="finding-inline">${badges([
        ['critical', '緊急'], ['high', '高'], ['medium', '中'], ['low', '低'], ['pending', '不明'],
      ])}</p>
      <p class="field-hint">重要度が未取得なら「不明」と表示します。</p>
    </section>
    <section class="card">
      <h2>変更の進捗</h2>
      <p class="finding-inline">${badges([
        ['pending', '承認待ち'], ['approved', '承認済み'], ['rejected', '却下'], ['merged', 'マージ済み'],
      ])}</p>
      <p class="field-hint">変更の承認、マージ、配備後の再確認は別々に記録します。</p>
    </section>`,
};

export const Feedback = {
  name: '保存結果',
  argTypes: { success: { name: '保存成功', control: 'boolean' } },
  args: { success: false },
  render: ({ success }) => `
    <h1>保存結果</h1>
    ${success
      ? '<p class="msg msg-success" role="status">保存しました。監視対象は 3 件です。</p>'
      : '<p class="msg msg-error" role="alert">保存できませんでした。2 行目に重複したリポジトリがあります。</p>'}`,
};
