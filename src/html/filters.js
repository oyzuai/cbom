"use strict";
const rows = document.querySelectorAll("tbody tr");
const groups = document.querySelectorAll(".findings");
const filters = Array.from(document.querySelectorAll("select"));
const data = JSON.parse(document.getElementById("filters").textContent);
const count = document.getElementById("count");
function update() {
    let shown = 0;
    rows.forEach((row, index) => {
        row.hidden = !filters.every((filter, i) => !filter.value || filter.value === data[index][i]);
        if (!row.hidden) shown++;
    });
    const filtering = filters.some(filter => filter.value);
    groups.forEach(group => group.hidden = filtering && !group.querySelector("tbody tr:not([hidden])"));
    count.textContent = shown + " of " + rows.length + " entries";
}
filters.forEach((filter, i) => {
    const values = new Set(data.map(row => row[i]));
    Array.from(values).sort().forEach(value => filter.add(new Option(value, value)));
    filter.addEventListener("change", update);
});
document.querySelector("button").addEventListener("click", () => {
    filters.forEach(filter => filter.selectedIndex = 0);
    update();
});
if (rows.length) document.querySelector("fieldset").hidden = false;
update();
