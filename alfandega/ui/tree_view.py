"""Árvore expansível de um corpo JSON ou XML (o visualizador em árvore do Charles)."""

from __future__ import annotations

import gi

gi.require_version("Gtk", "4.0")
from gi.repository import Gio, GObject, Gtk  # noqa: E402

from ..core.body_tree import TreeNode  # noqa: E402
from ..i18n import tr  # noqa: E402
from .flows import bound_label_factory  # noqa: E402


class _Row(GObject.Object):
    name = GObject.Property(type=str)
    value = GObject.Property(type=str)

    def __init__(self, node: TreeNode) -> None:
        super().__init__()
        self.node = node
        self.name = node.name
        self.value = node.value


def _children(row: object, _data: object = None) -> Gio.ListModel | None:
    """Os filhos só viram linhas quando o nó é aberto: árvores grandes abrem na hora."""
    if not isinstance(row, _Row) or not row.node.children:
        return None
    store = Gio.ListStore(item_type=_Row)
    for child in row.node.children:
        store.append(_Row(child))
    return store


class BodyTreeView(Gtk.ScrolledWindow):
    def __init__(self) -> None:
        super().__init__(vexpand=True)
        self._root = Gio.ListStore(item_type=_Row)
        self._model = Gtk.TreeListModel.new(self._root, False, False, _children)
        view = Gtk.ColumnView(model=Gtk.NoSelection(model=self._model))
        for title, prop, expander in ((tr("Nome"), "name", True), (tr("Valor"), "value", False)):
            view.append_column(
                Gtk.ColumnViewColumn(
                    title=title,
                    factory=bound_label_factory(prop, expander=expander, classes=False),
                    expand=not expander,
                    resizable=True,
                )
            )
        self.set_child(view)

    def set_tree(self, tree: TreeNode | None) -> None:
        self._root.remove_all()
        if tree is None:
            return
        self._root.append(_Row(tree))
        first = self._model.get_row(0)
        if first is not None:
            first.set_expanded(True)

    def visible_names(self) -> list[str]:
        """Nomes das linhas abertas agora, de cima para baixo."""
        rows = (self._model.get_row(i) for i in range(self._model.get_n_items()))
        items = (row.get_item() for row in rows if row is not None)
        return [item.name for item in items if isinstance(item, _Row)]
