<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from 'vue';
import { withBase } from 'vitepress';

const props = defineProps<{
  src: string;
  alt: string;
  caption?: string;
}>();

const open = ref(false);

function onKeydown(e: KeyboardEvent) {
  if (e.key === 'Escape' && open.value) {
    open.value = false;
  }
}

onMounted(() => {
  window.addEventListener('keydown', onKeydown);
});

onBeforeUnmount(() => {
  window.removeEventListener('keydown', onKeydown);
});
</script>

<template>
  <figure class="tromba-figure">
    <button
      type="button"
      class="tromba-figure-trigger"
      :aria-label="`Inspect full-resolution screenshot: ${alt}`"
      @click="open = true"
    >
      <img
        :src="withBase(src)"
        :alt="alt"
        loading="lazy"
        decoding="async"
        class="tromba-figure-img"
      />
      <span class="tromba-figure-badge" aria-hidden="true">Click to zoom</span>
    </button>
    <figcaption v-if="caption" class="tromba-figure-caption">
      {{ caption }}
    </figcaption>
  </figure>

  <Teleport to="body">
    <div
      v-if="open"
      class="tromba-lightbox-backdrop"
      role="dialog"
      aria-modal="true"
      :aria-label="alt"
      @click.self="open = false"
    >
      <div class="tromba-lightbox-dialog">
        <div class="tromba-lightbox-toolbar">
          <span>{{ caption || alt }}</span>
          <button
            type="button"
            class="tromba-lightbox-close"
            @click="open = false"
          >
            Close (Esc)
          </button>
        </div>
        <img
          :src="withBase(src)"
          :alt="alt"
          class="tromba-lightbox-img"
        />
      </div>
    </div>
  </Teleport>
</template>
